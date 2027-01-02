"""
All-in-one scanner orchestrator.

Runs the full pipeline:

    Parse → App Context → Enhance → Detect → Verify
        → Build pipeline_output → Dynamic Test → Report

This is the implementation behind ``open-ant scan <path>``.

Each step:
 1. Writes its own ``{step}.report.json`` via ``step_context``.
 2. Can be individually skipped with ``--no-{step}`` flags.
 3. Feeds its outputs into the next step.

On completion, a final ``scan.report.json`` aggregates all step reports.
"""

import json
import os
import shutil
from typing import Any, Dict
import sys
from pathlib import Path

from core.scan_census import (census_from_step_summary,
                             format_census_human)
from core.schemas import (
    ScanResult, AnalysisMetrics, StepReport, verify_step_summary,
    dynamic_test_step_summary,
)
from core.step_report import step_context
from core import tracking
from utilities.llm_client import get_global_tracker
from utilities.child_interp import resolved_core_path
from utilities.file_io import normalize_results, read_json, write_json
from utilities.llm.adapter import LLMAuthError

# Import app context generator (optional)
try:
    from context.application_context import (
        generate_application_context,
        ignored_override_files,
        reset_ignored_override_files,
        save_context,
    )
    HAS_APP_CONTEXT = True
except ImportError:
    HAS_APP_CONTEXT = False



def resolve_call_graph_dirs(output_dir: str) -> dict[str | None, str]:
    """Directories holding a usable ``call_graph.json``, keyed by language.

    Multi-language runs write one per language under ``<run>/<lang>/`` and
    record them in ``call_graphs.json``; single-language runs keep the legacy
    flat layout. Both are resolved here so the re-filter does not need to know
    which shape it is looking at.

    Entries are validated against the filesystem rather than trusted from the
    index — a stale index would otherwise point the filter at a graph that no
    longer exists.

    Returns:
        ``{language: dir}``, or ``{None: run_dir}`` for the legacy layout, or
        ``{}`` when no call graph exists anywhere.
    """
    index_path = os.path.join(output_dir, "call_graphs.json")
    if os.path.exists(index_path):
        try:
            index = read_json(index_path)
        except (json.JSONDecodeError, OSError):
            index = {}
        dirs: dict[str | None, str] = {}
        for language, rel in (index or {}).items():
            candidate = os.path.join(output_dir, rel)
            if os.path.isfile(candidate):
                dirs[language] = os.path.dirname(candidate)
        return dirs

    if os.path.isfile(os.path.join(output_dir, "call_graph.json")):
        return {None: output_dir}
    return {}



def scope_entry_points_to_units(entry_point_ids, units: list[dict]) -> set:
    """Restrict promoted entry-point ids to those present in *units*.

    ``apply_reachability_filter`` unions ``extra_entry_points`` into its seed
    set BEFORE evaluating the empty-seed safety net. Passing the whole run's
    promoted ids to a single language's filter therefore hands it seeds that do
    not exist in that language's call graph: the seed set is non-empty, so the
    "no entry points — pass everything through rather than black out" guard
    never fires, BFS reaches nothing, and every unit of that language is
    dropped from the scan while it still reports success.

    Scoping per partition restores the guard: a language with no promoted units
    of its own gets an EMPTY seed set, which is exactly the condition the
    safety net is written to detect.
    """
    if not entry_point_ids:
        return set()
    unit_ids = {u.get("id") for u in units if u.get("id")}
    return {eid for eid in entry_point_ids if eid in unit_ids}


def partition_units_by_language(units: list[dict]) -> dict[str | None, list[dict]]:
    """Group units by their ``language`` stamp.

    Units from a legacy single-language dataset carry no stamp and group under
    ``None``. The partition is lossless: every input unit lands in exactly one
    bucket, so re-filtering per language cannot silently drop units.
    """
    parts: dict[str | None, list[dict]] = {}
    for unit in units:
        parts.setdefault(unit.get("language"), []).append(unit)
    return parts


def _relativize_home(path_str: str) -> str:
    """Strip the user's home prefix (~) from an absolute path (leak hygiene)."""
    home = os.path.expanduser("~")
    if path_str.startswith(home):
        return "~" + path_str[len(home):]
    return path_str


def _promotable_skip_count(by_class: dict, promote_set) -> int:
    """#602/#798: the skipped signals of the promotable CLASS —
    entry_point skips whose confidence is in THIS run's promote set
    (the promote gate at apply_signals). #798 changed the meaning: the
    validation universe is the DATASET, so a skipped id is ABSENT from
    the dataset by construction — these are promotable-class model
    INVENTIONS that could never promote, not an upper bound on lost
    promotions (the in-dataset out-of-batch class it used to bound is
    carried as a real signal since #798). Factored for testability: the
    guard tolerates malformed keys (never a report-assembly crash)."""
    total = 0
    for k, v in (by_class or {}).items():
        if (not isinstance(k, str) or not isinstance(v, int)
                or "/" not in k):
            continue
        kind, confidence = k.split("/", 1)
        if kind == "entry_point" and confidence in (promote_set or []):
            total += v
    return total


def aggregate_reachability_telemetry(per_lang: dict) -> dict:
    """#301: sum the per-language prune telemetry into the top-level record.

    The merged-run shape keeps the orphan/dead-cluster counts per language
    (under ``reachability_filter.per_language``) while the reporter reads only
    the top level — so on a multi-language scan the classification the
    reporter now forwards would otherwise exist but never reach it. Counts sum
    exactly; ``pruned_by_file`` merges per-file and re-caps at the module's
    top-20 (each language capped its own top-20, so a cross-language sum can
    miss a file outside its own language's cap — an advisory pointer, noted).
    Present-only: a record set without telemetry contributes nothing, and
    the result is empty when no language ran the classification.
    """
    agg: Dict[str, int] = {}
    by_file: Dict[str, int] = {}
    asym = 0
    # #602: the reachability-decomposition keys join the per-language sum —
    # a new per-language key is silently DROPPED by this whitelist (the
    # #328 class). Present-only per record: a language whose filter could
    # not measure the baseline (keep-all/none) contributes nothing —
    # never a fabricated 0.
    _measured_languages = 0
    _guard_sum: Dict[str, int] = {}   # #722: the orphan guard's counters, summed
    for record in per_lang.values():
        if not isinstance(record, dict):
            continue
        og = record.get("orphan_guard")
        if isinstance(og, dict):
            for key in ("would_prune_units", "orphan_roots", "retained_units",
                        "pruned_after_guard"):
                v = og.get(key)
                if isinstance(v, int) and not isinstance(v, bool):
                    _guard_sum[key] = _guard_sum.get(key, 0) + v
            _guard_sum["languages"] = _guard_sum.get("languages", 0) + 1
        for key in ("pruned_orphan_count", "pruned_in_dead_cluster_count",
                    "structural_reachable_units", "units_newly_reachable"):
            v = record.get(key)
            if isinstance(v, int):
                agg[key] = agg.get(key, 0) + v
                if key == "units_newly_reachable":
                    _measured_languages += 1
        v = record.get("pruned_forward_called_by_reachable_count")
        if isinstance(v, int):
            asym += v
        bf = record.get("pruned_by_file")
        if isinstance(bf, dict):
            for f, c in bf.items():
                if isinstance(c, int):
                    by_file[f] = by_file.get(f, 0) + c
    out: dict = {}
    out.update(agg)
    # #602: how many languages actually MEASURED the baseline — the
    # decomposition's denominator honesty (the rest could not: no LLM
    # extras / unfilterable / synthetic-only).
    if _measured_languages:
        out["reachability_baseline_languages"] = _measured_languages
    # #602 guard: the asym key's presence is keyed on the PRUNE telemetry
    # specifically — NOT on agg's truthiness (the decomposition keys make
    # agg truthy; a record with only structural/newly-reachable telemetry
    # must not fabricate a pruned_forward_called_by_reachable_count of 0 —
    # the exact #328-class trap this function's callers hit before).
    if asym or any(k in agg for k in
                   ("pruned_orphan_count", "pruned_in_dead_cluster_count")):
        # the hard invariant is always present when the classification ran —
        # a measured 0 is the healthy signal, not a fabricated one
        out["pruned_forward_called_by_reachable_count"] = asym
    if by_file:
        top = sorted(by_file.items(), key=lambda kv: (-kv[1], kv[0]))[:20]
        out["pruned_by_file"] = dict(top)
    # #602: the synthetic-only baseline marker lifts language-prefixed
    # (a string cannot sum) — the same shape as the warning lift above,
    # SORTED like its sibling so the joined string is deterministic.
    _bl = [f"{lang}: {r['reachability_baseline']}"
           for lang, r in sorted(per_lang.items())
           if isinstance(r, dict) and r.get("reachability_baseline")]
    if _bl:
        out["reachability_baseline"] = "; ".join(_bl)
    # per-language orphan advisories lift to the top level (the same shape
    # as the warning lift; its own key, never the reserved warning slot).
    advisories = [
        f"{lang}: {record['orphan_advisory']}"
        for lang, record in sorted(per_lang.items())
        if isinstance(record, dict) and record.get("orphan_advisory")
    ]
    if advisories:
        out["orphan_advisory"] = "; ".join(advisories)
    # #722: the guard's decision reaches the scan-wide aggregate (summed
    # across the languages that fired; absent when none did).
    if _guard_sum:
        out["orphan_guard"] = _guard_sum
    return out

def same_model_verification_note(analyze_binding, verify_binding) -> str | None:
    """#302: a note when analyze and verify resolve to the same model.

    A legitimate configuration, but Stage 2 is then not an independent
    instrument — the adjudication shares the model's blind spots, and a
    high disagreement rate does not establish independence. The note makes
    that visible in the scan banner and the step summary.
    """
    if analyze_binding is None or verify_binding is None:
        return None
    if (getattr(analyze_binding, "model", None) == getattr(verify_binding, "model", None)
            and getattr(analyze_binding, "provider_name", None)
            == getattr(verify_binding, "provider_name", None)):
        return (
            f"analyze and verify use the same model "
            f"({analyze_binding.provider_name}/{analyze_binding.model}); "
            "Stage 2 is not an independent instrument — adjudication shares "
            "the model's blind spots, so the disagreement rate does not "
            "establish independence")
    return None


def _post_verify_metrics(analyze_metrics, verify_result) -> "AnalysisMetrics":
    """#681: the post-verify envelope, extracted — ONE authority the tests
    can drive. The folds (previously inline in scan_repository):

    - ``inconclusive`` += disagreed_inconclusive (#509: an explicitly
      unconfirmable finding threads to inconclusive, never into safe).
    - ``protected`` += disagreed_protected (#622: protected-by-controls,
      not inherently-safe) AND #681: += consistency_protected (an agreed
      row the consistency pass rewrote — the destination previously
      reached NO envelope column: the analysis metrics counted the
      Stage-1 verdict and disagreed_* counts only agree=False rows, so
      the envelope was the outlier surface against its own recount).
    - ``safe`` += disagreed (#622: only genuine downgrades to safe) AND
      #681: += consistency_safe (the same sum-to-total property).
    - #679: an unrecognised verdict never reaches the disagreed arm — it
      counts as error_count upstream.
    """
    return AnalysisMetrics(
        total=analyze_metrics.total,
        vulnerable=verify_result.confirmed_vulnerabilities,
        bypassable=0,
        inconclusive=(
            analyze_metrics.inconclusive
            + getattr(verify_result, "disagreed_inconclusive", 0)
            + getattr(verify_result, "consistency_inconclusive", 0)
            # #744 (the r1-F1 catch): retire the Stage-1 count for the
            # ESCALATED rows Stage 2 moved out of inconclusive — they are
            # re-bucketed by the outcome (confirmed/disagreed/consistency
            # already count them); without this the sum-to-total partition
            # over-sums by exactly the moved count (sum=4/total=3 in the
            # hunt's executed probe — the #681 class the envelope exists
            # to prevent).
            - getattr(verify_result, "escalated_inconclusive_moved", 0)
        ),
        protected=analyze_metrics.protected
        + getattr(verify_result, "disagreed_protected", 0)
        + getattr(verify_result, "consistency_protected", 0),
        safe=analyze_metrics.safe
        + getattr(verify_result, "disagreed", 0)
        + getattr(verify_result, "consistency_safe", 0)
        # #743: retire the Stage-1 count for the SAFE-disagreement rows
        # Stage 2 moved out of safe — they are re-bucketed by their
        # Stage-2 outcome (confirmed/disagreed_*/error_count already
        # count them); without this the sum-to-total partition over-sums
        # by exactly the moved count (the #744 retirement's sibling).
        - getattr(verify_result, "escalated_safe_moved", 0),
        errors=analyze_metrics.errors + verify_result.error_count,
        verified=verify_result.findings_verified,
        stage2_agreed=verify_result.agreed,
        stage2_disagreed=verify_result.disagreed,
        stage2_disagreed_protected=verify_result.disagreed_protected,
        needs_review=verify_result.needs_review,
    )


def scan_repository(
    repo_path: str,
    output_dir: str,
    language: str = "auto",
    languages: list[str] | None = None,
    excluded_languages: dict[str, str] | None = None,
    strict_languages: bool = False,
    processing_level: str = "reachable",
    verify: bool = False,
    generate_context: bool = True,
    generate_report: bool = True,
    skip_tests: bool = True,
    limit: int | None = None,
    llm_config_name: str | None = None,
    enhance: bool = True,
    enhance_mode: str = "agentic",
    dynamic_test: bool = False,
    workers: int = 8,
    backoff_seconds: int = 30,
    repo_name: str | None = None,
    repo_url: str | None = None,
    commit_sha: str | None = None,
    diff_manifest: str | None = None,
    llm_reachability: bool = False,
    llm_reachability_max_code_bytes: int = 1500,
    library_mode: bool = False,
) -> ScanResult:
    """Scan a repository for vulnerabilities.

    Orchestrates the full OpenAnt pipeline:

    1. **Parse** repository into a dataset
    2. **App Context** — generate application context (optional)
    3. **Enhance** — add security context via agentic/single-shot LLM (optional)
    4. **Detect** — Stage 1 vulnerability detection
    5. **Verify** — Stage 2 attacker simulation (optional)
    6. **Build pipeline_output.json** — bridge format for reports + dynamic tests
    7. **Dynamic Test** — Docker-isolated exploit testing (optional, off by default)
    8. **Report** — summary + disclosure documents (optional, merges dynamic test results)

    Args:
        repo_path: Path to the repository to scan.
        output_dir: Directory for all output files.
        language: ``"auto"``, ``"python"``, ``"javascript"``, ``"go"``, or ``"c"``.
        languages: Optional explicit list of languages to parse. With more than
            one entry the parse fans out per language into ``<output_dir>/<lang>/``
            and the datasets are merged; every later stage still runs ONCE over
            the merged dataset. Omitted or single-element means the unchanged
            single-language path.
        strict_languages: If True, abort when any selected language fails to
            parse instead of continuing with the survivors.
        processing_level: ``"all"``, ``"reachable"``, ``"codeql"``, or ``"exploitable"``.
        verify: If True, run Stage 2 attacker simulation after detection.
        generate_context: If True, generate application context (reduces FP).
        generate_report: If True, generate summary + disclosure reports.
        skip_tests: If True, exclude test files from parsing (default: True).
        limit: Max number of units to analyze and enhance (the LLM
            reachability pass still reviews the full codebase).
        enhance: If True, run agentic/single-shot context enhancement.
        enhance_mode: ``"agentic"`` (thorough) or ``"single-shot"`` (fast).
        dynamic_test: If True, run Docker-isolated dynamic testing (requires Docker).
        workers: Number of parallel workers for LLM steps (default: 8).
        backoff_seconds: Seconds to wait when rate-limited (default: 30).

    Returns:
        ScanResult with paths to all generated files and metrics.
    """
    repo_path = os.path.abspath(repo_path)
    output_dir = os.path.abspath(output_dir)
    os.makedirs(output_dir, exist_ok=True)

    # Reset tracking
    tracking.reset_tracking()

    # Build the registry once at scan start. Sub-steps reuse it, so
    # a single --llm-config controls every phase without each step
    # re-reading the config file or having to thread the name through.
    # ``probe_registry_or_raise`` runs a 1-token probe per unique
    # (provider, model) pair before any expensive work begins, so bad
    # keys / typo'd model IDs / unreachable endpoints surface here as
    # a clean LLMError rather than mid-scan.
    from utilities.llm import (
        binding_policy_summary,
        build_phase_registry,
        load_config_file,
        probe_registry_or_raise,
        resolve_llm_config,
    )
    cf = load_config_file()
    registry = build_phase_registry(cf, resolve_llm_config(cf, llm_config_name))
    print(f"[Scan] LLM config: {registry.config_name}", file=sys.stderr)
    probe_registry_or_raise(registry)

    result = ScanResult(output_dir=output_dir)
    collected_step_reports: list[dict] = []

    # Count total steps for progress display
    total_steps = _count_steps(
        generate_context, enhance, verify, generate_report, dynamic_test,
        llm_reachability=llm_reachability,
    )
    step_num = 0

    def _step_label(name: str) -> str:
        nonlocal step_num
        # #219: a "Skipping ..." notice is not a performed step; the denominator
        # (_count_steps) counts only steps that RUN, so numbering skips too
        # pushed the numerator past the total (e.g. the report step printed as
        # [8/7]). Render skips without a step number.
        if name.startswith("Skipping"):
            return f"  - {name}"
        step_num += 1
        return f"[{step_num}/{total_steps}] {name}"

    _print_banner(repo_path, output_dir, language, processing_level,
                  verify, generate_context, enhance, enhance_mode,
                  generate_report, dynamic_test, workers, backoff_seconds)

    # ---------------------------------------------------------------
    # Step 1: Parse
    # ---------------------------------------------------------------
    from core.parser_adapter import parse_repository
    from core.schemas import ParseResult

    # When LLM reachability is enabled the stage must see ALL units so it can
    # identify entry points the structural pass would miss.  Parse with "all"
    # here; the structural filter is re-applied after LLM signals are merged.
    effective_parse_level = (
        "all" if (llm_reachability and processing_level != "all") else processing_level
    )

    print(_step_label("Parsing repository..."), file=sys.stderr)
    if effective_parse_level != processing_level:
        print(
            "  [LLM reachability] parsing all units; structural filter runs after LLM signals",
            file=sys.stderr,
        )

    with step_context("parse", output_dir, inputs={
        "repo_path": repo_path,
        "language": language,
        "processing_level": effective_parse_level,
        "skip_tests": skip_tests,
    }) as ctx:
        if languages and len(languages) > 1:
            # Fan out per language, then merge into the single dataset every
            # later stage consumes. Post-parse stages are unchanged and still
            # run ONCE — the merge is what makes that possible.
            from core.dataset_merge import (
                merge_analyzer_outputs,
                merge_datasets,
                write_call_graph_index,
            )
            from core.parser_adapter import (
                _maybe_apply_diff_filter,
                parse_repository_multi,
            )

            outcomes = parse_repository_multi(
                repo_path=repo_path,
                run_dir=output_dir,
                languages=languages,
                processing_level=effective_parse_level,
                skip_tests=skip_tests,
                library_mode=library_mode,
                strict=strict_languages,
            )
            _dataset_path = os.path.join(output_dir, "dataset.json")
            _analyzer_path = os.path.join(output_dir, "analyzer_output.json")
            _merge_stats = merge_datasets(outcomes, _dataset_path)
            merge_analyzer_outputs(outcomes, _analyzer_path)
            write_call_graph_index(
                outcomes, os.path.join(output_dir, "call_graphs.json")
            )

            _failed = [o for o in outcomes if not o.ok]
            parse_result = ParseResult(
                dataset_path=_dataset_path,
                analyzer_output_path=(
                    _analyzer_path if os.path.exists(_analyzer_path) else None
                ),
                units_count=_merge_stats.total_units,
                # Scalar stays the PRIMARY language: it is serialized into JSON
                # the Go CLI unmarshals.
                language=_merge_stats.languages[0] if _merge_stats.languages else language,
                processing_level=effective_parse_level,
                languages=_merge_stats.languages,
                language_stats=_merge_stats.units_per_language,
                per_language={o.language: o.to_dict() for o in outcomes},
                parse_errors=[o.to_dict() for o in _failed],
            )
            # Applied once against the MERGED dataset, not per language.
            _maybe_apply_diff_filter(parse_result, output_dir, diff_manifest)
        else:
            parse_result = parse_repository(
                repo_path=repo_path,
                output_dir=output_dir,
                language=(languages[0] if languages else language),
                processing_level=effective_parse_level,
                skip_tests=skip_tests,
                diff_manifest=diff_manifest,
                library_mode=library_mode,
            )

        ctx.summary = {
            "total_units": parse_result.units_count,
            "language": parse_result.language,
            "processing_level": parse_result.processing_level,
        }
        # #600: the discovery block (outcomes — the excluded dirs NAMED;
        # skip_tests stays in the inputs: it is config, not a result). The
        # per-language spec is read via getattr BEFORE ScanResult
        # population (duck-typed stub ParseResults carry per_language=None).
        _pl = getattr(parse_result, "per_language", None) or {}
        _probe = ScanResult(output_dir=output_dir,
                            language=parse_result.language or "unknown")
        _probe.per_language = _pl
        ctx.summary["discovery"] = _collect_discovery(_probe)
        # If the parse step generated a diff_stats report, attach it.
        _diff_report = os.path.join(output_dir, "diff_filter.report.json")
        if os.path.exists(_diff_report):
            try:
                ctx.summary["diff_stats"] = read_json(_diff_report)
            except Exception as e:
                # #714 (#257's pattern, the scanner's own site): read_json
                # opens strict UTF-8 — a bad-encoding diff_filter.report.json
                # raised UnicodeDecodeError (a ValueError, outside the old
                # narrow clause) out of the parse step_context, which
                # re-raises — the whole SCAN aborted at Step 1, before the
                # reporter's own degrade for the same file was ever reached.
                # The summary degrades to "no diff_stats", never crashes.
                print(f"  WARNING: could not read {_diff_report}: {e}",
                      file=sys.stderr)
        ctx.outputs = {
            "dataset_path": parse_result.dataset_path,
            "analyzer_output_path": parse_result.analyzer_output_path,
        }

    result.dataset_path = parse_result.dataset_path
    result.analyzer_output_path = parse_result.analyzer_output_path
    result.units_count = parse_result.units_count
    result.language = parse_result.language
    # getattr with defaults: `parse_repository` is duck-typed by callers and
    # test stubs that predate these fields. Attribute access would turn a
    # missing optional field into an AttributeError mid-scan.
    result.languages = getattr(parse_result, "languages", []) or []
    result.language_stats = getattr(parse_result, "language_stats", {}) or {}
    result.per_language = getattr(parse_result, "per_language", {}) or {}
    result.parse_errors = getattr(parse_result, "parse_errors", []) or []
    result.excluded_languages = dict(excluded_languages or {})
    collected_step_reports.append(_load_step_report(output_dir, "parse"))

    print(f"  Parsed: {parse_result.units_count} units ({parse_result.language})",
          file=sys.stderr)
    print(file=sys.stderr)

    # Active dataset path — may be updated by enhance step
    active_dataset_path = parse_result.dataset_path

    # ---------------------------------------------------------------
    # Step 2: Application Context (optional)
    # ---------------------------------------------------------------
    app_context_path: str | None = None
    if generate_context and HAS_APP_CONTEXT:
        print(_step_label("Generating application context..."), file=sys.stderr)

        with step_context("app-context", output_dir, inputs={
            "repo_path": repo_path,
            "llm": binding_policy_summary(registry, "app_context"),
        }) as ctx:
            # A threat model committed to the scanned repo is authoritative and
            # short-circuits generation. Loaded OUTSIDE the try below on
            # purpose: a malformed one must abort the scan rather than degrade
            # into a default context, because silently applying the wrong
            # security model to every finding is worse than failing loudly.
            from context.threat_model import load_threat_model

            threat_model_ctx = load_threat_model(Path(repo_path))

            if threat_model_ctx is not None:
                app_context_path = os.path.join(output_dir, "application_context.json")
                save_context(threat_model_ctx, Path(app_context_path))
                result.app_context_path = app_context_path
                result.context_source = "threat_model"
                # R5: carry the file's provenance (sha over raw bytes) and the
                # previously discarded permissive-model warnings onto the result
                # so both land in scan.report.json / pipeline_output.json rather
                # than reaching only stderr (which CI discards).
                result.threat_model_sha256 = threat_model_ctx.source_sha256
                result.threat_model_warnings = list(
                    threat_model_ctx.permissive_warnings
                )
                ctx.summary = {
                    "application_type": threat_model_ctx.application_type,
                    "context_source": "threat_model",
                }
                ctx.outputs = {"app_context_path": app_context_path}
                print(
                    "  Using repo-supplied threat model: "
                    f"{threat_model_ctx.application_type}",
                    file=sys.stderr,
                )
            else:
                try:
                    # #956: the note read below (both arms + finally) must be
                    # THIS attempt's loader outcome. The loader's record is
                    # process state it clears only when it runs; an attempt that
                    # never reaches it (a stubbed generator; a second scan in
                    # one process) would otherwise inherit an earlier scan's
                    # rejection as a false note on a repo with no override.
                    reset_ignored_override_files()
                    context = generate_application_context(
                        Path(repo_path), registry.get("app_context")
                    )
                    app_context_path = os.path.join(
                        output_dir, "application_context.json"
                    )
                    save_context(context, Path(app_context_path))
                    result.app_context_path = app_context_path
                    # #322: the manual-override branch (OPENANT.json /
                    # OPENANT.md authored by the SCANNED repo) is a distinct
                    # source — recording "generated" suppressed the
                    # deterministic provenance banner, which exists precisely
                    # to disclose a repo-controlled security model in a way
                    # a hostile file cannot steer. Carry the exclusion
                    # volume + warnings onto the result (the R5 pattern).
                    if getattr(context, "source", "") == "manual":
                        result.context_source = "repo_manual"
                        result.manual_exclusions = len(
                            context.not_a_vulnerability or [])
                        result.manual_override_warnings = list(
                            context.override_warnings or [])
                        result.manual_override_filename = (
                            context.override_filename or "")
                        print(
                            "  Using repo-committed override "
                            f"({result.manual_exclusions} exclusion(s))",
                            file=sys.stderr,
                        )
                    else:
                        result.context_source = "generated"
                    ctx.summary = {
                        "application_type": context.application_type,
                        "context_source": result.context_source,
                        **_ignored_override_note(),
                    }
                    ctx.outputs = {"app_context_path": app_context_path}
                    print(f"  App type: {context.application_type}", file=sys.stderr)
                    # #738 (the issue's shape 2): the DEFAULT-mode directive.
                    # The parse-time reachability filter ran BEFORE this
                    # classification existed and pruned the exported public
                    # API; without --llm-reachability there is no
                    # post-context re-filter to derive the seeding into —
                    # the operator must re-run, and the scan must SAY so,
                    # never leave the pruned set reading as complete
                    # coverage. (With --llm-reachability the re-filter
                    # derives it — the shape-1 half — so the directive is
                    # only for the mode that cannot.)
                    if (context.application_type == "library"
                            and not library_mode
                            and not llm_reachability
                            and processing_level != "all"):
                        print(
                            "  NOTE: app-context classified this target as "
                            "a library, but the structural reachability "
                            "filter ran without --library-mode — it covers "
                            "only what its seeds reach, never the "
                            "library's exported public API (re-run with "
                            "--library-mode, or --llm-reachability, whose "
                            "post-context re-filter derives it "
                            "automatically).",
                            file=sys.stderr)
                except Exception as e:
                    print(f"  WARNING: App context generation failed: {e}",
                          file=sys.stderr)
                    print("  Continuing without app context.", file=sys.stderr)
                    # Record the crash like the enhance/verify/dynamic-test
                    # handlers do — otherwise the degraded scan (default threat
                    # model) is absent from result.skipped_steps / scan.report.json
                    # / pipeline_output.json and the summary claims "No steps were
                    # skipped" (only the per-step report + stderr carried it).
                    # #956: the rejected-override note rides beside the failure -
                    # this is the arm whose remedy text tells the operator to
                    # write the OPENANT.md that is already sitting, rejected, in
                    # the repo; the step report must say so.
                    _record_step_failure(ctx, result, "app-context", e,
                                         **_ignored_override_note())
                finally:
                    # #956: an override file found and rejected is a record on
                    # the result on BOTH arms. The LOADER owns the record (it
                    # runs first and clears on entry); reading it off the
                    # generated context lost the note whenever generation
                    # raised after the rejection (unsupported type, no sources,
                    # a provider error) - the path the remedy text steers
                    # operators onto.
                    result.ignored_override_files = _ignored_override_note().get(
                        "ignored_override_files", [])

        collected_step_reports.append(_load_step_report(output_dir, "app-context"))
    elif generate_context:
        print(_step_label("Skipping application context (module not available)."),
              file=sys.stderr)
        _record_skip(result, "app-context", "module_unavailable")
    else:
        print(_step_label("Skipping application context (--no-context)."),
              file=sys.stderr)
        # Skipping is a legitimate operator choice, but doing it silently while
        # the repo ships a threat model means the scan runs under a different
        # security model than the repository declares, invisibly.
        if (Path(repo_path) / "OPENANT.THREATMODEL.md").exists():
            print(
                "  NOTE: this repository ships an OPENANT.THREATMODEL.md, which "
                "--no-context discards. The scan will NOT use its attacker "
                "profiles or vulnerability criteria.",
                file=sys.stderr,
            )
        _record_skip(result, "app-context", "not_requested")
    print(file=sys.stderr)

    # ---------------------------------------------------------------
    # Step 2.5: LLM Reachability review (optional, opt-in)
    # ---------------------------------------------------------------
    # Runs after parse + app-context and before enhance/analyze. Because parse
    # was done with processing_level="all" (when filtering is requested), the
    # LLM sees every unit in the codebase and can identify entry points the
    # structural heuristics would miss.  After signals are applied the
    # structural reachability filter is re-run with LLM-promoted entry points
    # added as extra BFS seeds, so the final dataset honours the user's
    # requested processing_level.  Threading app_context into the prompt helps
    # the model reason about expected entry points (e.g. "this is a web_app,
    # look for HTTP handlers").
    if llm_reachability:
        from core.llm_reachability import (
            analyze_reachability,
            apply_signals,
            signals_to_json,
        )

        llm_reach_binding = registry.get("llm_reach")
        print(_step_label("Running LLM reachability review..."), file=sys.stderr)

        with step_context("llm-reachability", output_dir, inputs={
            "dataset_path": active_dataset_path,
            "model": llm_reach_binding.model,
            "provider": llm_reach_binding.provider_name,
            "llm": binding_policy_summary(registry, "llm_reach"),
        }) as ctx:
            try:
                dataset = read_json(active_dataset_path)
            except Exception as exc:
                # Broaden beyond (OSError, json.JSONDecodeError): read_json opens
                # strict UTF-8, so a bad-encoding dataset raises UnicodeDecodeError
                # (a ValueError). NOTE: this inner guard predates the whole-body
                # wrap below (#268) and stays for its precise skip reason; the
                # body wrap catches everything else (corrupt call_graph.json in
                # the re-filter, failed writes) and degrades the same way.
                print(f"  WARNING: failed to load dataset: {exc}", file=sys.stderr)
                # Record the crash so the degraded reachability pass (no
                # LLM-promoted entry points -> potential missed vulns) is
                # visible in the artifacts, not only on CI-discarded stderr.
                _record_step_failure(ctx, result, "llm-reachability", exc)
                dataset = None

            # #268: guard the WHOLE stage body (the pattern enhance/verify
            # use), not just the dataset read — a non-LLM failure below
            # (corrupt call_graph.json in the re-filter at parser_adapter,
            # a failed write_json) previously aborted the whole scan via
            # step_context re-raise instead of degrading to a recorded skip.
            # Provider errors are NOT at issue: analyze_reachability already
            # skips failed batches, re-raising only LLMAuthError by design —
            # and that one MUST still abort (bad credentials must not be
            # silently skipped into a "successful" degraded scan).
            pre_llmreach_units_count = result.units_count
            # #516: whether the re-filtered dataset reached disk. write_json
            # is ATOMIC (temp + fsync + os.replace) — after it returns, the
            # disk IS the post-filter dataset and downstream consumes the
            # DISK (enhance/analyze read active_dataset_path, never this
            # local). A post-write bookkeeping failure must therefore leave
            # units_count describing the post-filter state, not restore the
            # pre-stage count over a persisted dataset.
            dataset_persisted = False
            try:
                if dataset is not None:
                    app_ctx_payload = None
                    if app_context_path and os.path.exists(app_context_path):
                        try:
                            app_ctx_payload = read_json(app_context_path)
                        except Exception as exc:
                            # Broad like the dataset load above: this optional
                            # app-context read must never abort the scan. read_json
                            # opens strict UTF-8, so a bad-encoding self-written file
                            # raises UnicodeDecodeError (not OSError/JSONDecodeError);
                            # a missing payload just means the reachability prompt
                            # runs without the extra app-context hint. Warn (like the
                            # dataset-load sibling) so this recall-affecting
                            # degradation is visible, not silent.
                            print(
                                f"  WARNING: could not read app context for "
                                f"reachability ({exc}); continuing without the "
                                f"app-context hint.",
                                file=sys.stderr,
                            )
                            app_ctx_payload = None

                    # --limit governs the analyze AND enhance stages, not how many units the
                    # LLM reachability pass reviews — it must see the full
                    # codebase to find missed entry points.
                    # #294: collect parse-level batch-drop stats so the
                    # step report's units_reviewed stops implying full
                    # coverage when batches were dropped.
                    reach_stats: Dict[str, Any] = {}
                    signals = analyze_reachability(
                        dataset=dataset,
                        app_context=app_ctx_payload,
                        binding=llm_reach_binding,
                        max_code_bytes=llm_reachability_max_code_bytes,
                        stats=reach_stats,
                        # #532: resume parity with the checkpointed stages —
                        # per-unit records under the family's backend-identity
                        # gate; a relaunch adopts matching units instead of
                        # re-paying the whole pass.
                        checkpoint_path=os.path.join(
                            output_dir, "llm_reach_checkpoints"),
                        tracker=get_global_tracker(),
                    )
                    summary = apply_signals(dataset, signals)

                    signals_path = os.path.join(output_dir, "llm_reachability.json")
                    write_json(signals_path, {"signals": signals_to_json(signals)}, indent=2)

                    pre_filter_count = len(dataset.get("units", []))
                    post_filter_count = pre_filter_count
                    refilter_supported = False
                    # #738 (the T1-r1 F1 catch): the derived-mode flag is a
                    # PRE-STAGE local, initialized here — the summary build
                    # reads it UNCONDITIONALLY below, and the re-filter
                    # block is level- and call-graph-gated (a --level all
                    # run or a parser that persists no call_graph.json
                    # never enters it; an in-block-only assignment left
                    # EVERY such run crashing the step into skipped/failed
                    # with an UnboundLocalError — the #268 guard swallowed
                    # it and the whole llm-reach telemetry silently went).
                    _derived_library_mode = False

                    # Re-apply the structural reachability filter using
                    # LLM-promoted entry points as additional BFS seeds.
                    # Only possible when the parser persisted call_graph.json.
                    # Which parsers do so is determined by PROBING THE FILESYSTEM
                    # below, not by a hardcoded language list — an earlier comment
                    # here claimed only Python and Zig persist it, which is wrong
                    # (JavaScript writes a fully-formed call_graph.json too). Keep
                    # this probe-based: parsers gain and lose the behaviour over
                    # time, and a stale list here would silently skip re-filtering
                    # for a language that actually supports it.
                    if processing_level != "all":
                        cg_dirs = resolve_call_graph_dirs(output_dir)
                        if cg_dirs:
                            from core.parser_adapter import apply_reachability_filter

                            # #738: derive the library seeding from the
                            # classification the app-context step already
                            # wrote (the issue's shape 1). The parse-time
                            # filter ran BEFORE app-context existed, so a
                            # library's exported public API is already
                            # pruned; THIS post-context re-filter is the one
                            # place the classification can still matter.
                            # Derive only when the CLI flag is absent AND
                            # the payload says library — and RECORD it: the
                            # classification is nondeterministic across
                            # runs (the issue's compounding hazard — a
                            # resume can flip library to unsupported), so
                            # the artifact must show WHICH mode the run
                            # used, never silently.
                            if (not library_mode and app_context_path
                                    and _read_app_type(app_context_path)
                                    == "library"):
                                _derived_library_mode = True
                                print(
                                    "  NOTE: app-context classified this "
                                    "target as a library; the re-filter "
                                    "seeds the exported public API "
                                    "(--library-mode DERIVED from the "
                                    "classification — set the flag "
                                    "explicitly to pin it across runs).",
                                    file=sys.stderr)
                            _effective_library_mode = (
                                library_mode or _derived_library_mode)

                            llm_promoted_ids = {
                                u["id"] for u in dataset.get("units", [])
                                if u.get("is_entry_point") and u.get("id")
                            }
                            partitions = partition_units_by_language(
                                dataset.get("units", [])
                            )
                            kept: list[dict] = []
                            unfilterable: dict[str, int] = {}
                            # Per-language reachability_filter stats, aggregated back
                            # onto the rebuilt dataset below. Without this the rebuild
                            # at `dataset = {**dataset, "units": kept}` carried the
                            # ORIGINAL (pre-LLM) metadata, so the reporter rendered
                            # "reachability filtering not applied" on a scan that DID
                            # prune via the LLM-seeded re-filter.
                            refilter_by_language: dict[str, dict] = {}

                            for lang, lang_units in partitions.items():
                                lang_dir = cg_dirs.get(lang)
                                if lang_dir is None and None in cg_dirs:
                                    # Legacy flat layout: one graph covers everything.
                                    lang_dir = cg_dirs[None]
                                if lang_dir is None:
                                    # This language's parser persisted no call graph,
                                    # so its units pass through unfiltered — the
                                    # pre-existing behaviour, now scoped per language
                                    # instead of disabling the filter for the whole
                                    # scan just because the primary lacked a graph.
                                    unfilterable[lang or "unknown"] = len(lang_units)
                                    kept.extend(lang_units)
                                    continue

                                # Deep-copy metadata: the shallow {**dataset} copy
                                # shares the nested metadata dict across every
                                # per-language call, so each filter's stats
                                # overwrote the previous language's.
                                lang_dataset = {
                                    **dataset,
                                    "units": lang_units,
                                    "metadata": dict(dataset.get("metadata") or {}),
                                }
                                filtered = apply_reachability_filter(
                                    lang_dataset,
                                    lang_dir,
                                    processing_level,
                                    extra_entry_points=scope_entry_points_to_units(
                                        llm_promoted_ids, lang_units
                                    ),
                                    # #738: the derived-or-explicit mode —
                                    # the classification the step can
                                    # already see, never the stale CLI-only
                                    # decision.
                                    library_mode=_effective_library_mode,
                                )
                                kept.extend(filtered.get("units", []))
                                _rf = (filtered.get("metadata") or {}).get(
                                    "reachability_filter"
                                )
                                if _rf:
                                    refilter_by_language[lang or "unknown"] = _rf

                            # Rebuild the dataset, aggregating the per-language filter
                            # stats into metadata so the reporter reads a real record
                            # instead of the stale pre-LLM one. Unfilterable languages
                            # (no call graph) are folded in as pass-throughs so the
                            # aggregate reconciles with len(kept).
                            _new_md = dict(dataset.get("metadata") or {})
                            # Only stamp a record when a real per-language filter ran.
                            # If every language was unfilterable (no call graph), the
                            # units passed through untouched, so leaving no record —
                            # the honest "not applied" signal — is correct; a "0%
                            # reduction" record would falsely claim filtering happened.
                            if refilter_by_language:
                                _per_lang = dict(refilter_by_language)
                                _unfiltered = 0
                                for _lang, _cnt in unfilterable.items():
                                    _unfiltered += _cnt
                                    _per_lang[_lang] = {
                                        "original_units": _cnt,
                                        "entry_points": 0,
                                        "reachable_units": _cnt,
                                        "filtered_out": 0,
                                        "reduction_percentage": 0,
                                        "unfilterable": True,
                                    }
                                _orig = sum(
                                    r.get("original_units", 0) for r in _per_lang.values()
                                )
                                _reach = sum(
                                    r.get("reachable_units", 0) for r in _per_lang.values()
                                )
                                _agg = {
                                    **aggregate_reachability_telemetry(_per_lang),
                                    "original_units": _orig,
                                    "entry_points": sum(
                                        r.get("entry_points", 0) for r in _per_lang.values()
                                    ),
                                    "reachable_units": _reach,
                                    "filtered_out": _orig - _reach,
                                    # Units that flowed through unfiltered (no call
                                    # graph for their language) — folded into the
                                    # totals above but surfaced explicitly so the
                                    # record never silently claims they were filtered.
                                    "unfiltered_units": _unfiltered,
                                    "reduction_percentage": (
                                        round((1 - _reach / _orig) * 100, 1)
                                        if _orig
                                        else 0
                                    ),
                                    "per_language": _per_lang,
                                    # #738: the derived-mode disclosure rides
                                    # the AGGREGATE too — the operator diffing
                                    # two dataset.json coverage deltas (the
                                    # issue's 23-vs-288 case) reads THIS
                                    # record, not the step report; the
                                    # classification lottery can flip the
                                    # derived mode across runs and the
                                    # per-language library_mode keys below
                                    # explain the delta only when the
                                    # derivation is named beside them.
                                    **({"library_mode_derived": True}
                                       if _derived_library_mode else {}),
                                    # #738: the top-level seeding mode —
                                    # the per-language records carry it, but
                                    # this whitelist is what the aggregate
                                    # keeps; the operator diffing datasets
                                    # reads the TOP level.
                                    "library_mode": _effective_library_mode,
                                }
                                # Lift any per-language advisory (e.g. an empty-seed
                                # blackout — a language that flowed through unfiltered
                                # because it had no real entry points) to the top
                                # level, where the reporter reads it (reporter.py:505).
                                # Without this the record reads "filter applied, N%
                                # reduction" while hiding that a language blacked out —
                                # the exact fidelity gap this record exists to close.
                                _warnings = [
                                    f"{_lang}: {_r['warning']}"
                                    for _lang, _r in _per_lang.items()
                                    if _r.get("warning")
                                ]
                                if _warnings:
                                    _agg["warning"] = "; ".join(_warnings)
                                # #328 (wave r1, three axes): the fixed
                                # whitelist above dropped the three new level
                                # keys — the issue's exact defect survived on
                                # the --llm-reachability path (the record the
                                # reporter reads is rebuilt from this _agg,
                                # and the per-language copies never surface).
                                # Lift the fallback warnings language-prefixed
                                # (the same shape as the warning lift); the
                                # LEVEL fields only when every per-language
                                # record that has one AGREES (a multi-language
                                # scan with mixed levels claims nothing).
                                _fb = [
                                    f"{_lang}: {_r['level_fallback_warning']}"
                                    for _lang, _r in _per_lang.items()
                                    if _r.get("level_fallback_warning")
                                ]
                                if _fb:
                                    _agg["level_fallback_warning"] = "; ".join(_fb)
                                for _lk in ("requested_processing_level",
                                            "effective_processing_level"):
                                    _vals = {
                                        _r.get(_lk)
                                        for _r in _per_lang.values()
                                        if isinstance(_r, dict)
                                        and isinstance(_r.get(_lk), str) and _r.get(_lk)
                                    }
                                    if len(_vals) == 1:
                                        _agg[_lk] = next(iter(_vals))

                                _new_md["reachability_filter"] = _agg
                            else:
                                # No real filter ran (every language unfilterable):
                                # honour the "not applied" contract by clearing any
                                # record inherited from an upstream merge, so a stale
                                # record can never misdescribe the passed-through units.
                                _new_md.pop("reachability_filter", None)
                            dataset = {**dataset, "units": kept, "metadata": _new_md}
                            post_filter_count = len(kept)
                            result.units_count = post_filter_count
                            refilter_supported = True

                            for lang, count in unfilterable.items():
                                print(
                                    f"\n  WARNING: {lang} persisted no call_graph.json; "
                                    f"{count} unit(s) skip post-LLM re-filtering and "
                                    f"flow to downstream stages unfiltered.",
                                    file=sys.stderr,
                                )
                        else:
                            # Parser doesn't persist call_graph.json — the full
                            # unfiltered dataset will flow to downstream stages.
                            # Warn loudly so the cost impact is visible.
                            print(
                                f"  WARNING: --llm-reachability with "
                                f"--level {processing_level}: "
                                f"{parse_result.language} does not yet support "
                                f"post-LLM re-filtering (call_graph.json not found). "
                                f"Downstream stages will process all "
                                f"{pre_filter_count} units instead of the filtered "
                                f"subset — this may significantly increase cost.",
                                file=sys.stderr,
                            )

                    # Persist final dataset so downstream stages see promoted
                    # entry points, per-unit signals, and the applied filter.
                    write_json(active_dataset_path, dataset, indent=2)
                    dataset_persisted = True

                    ctx.summary = {
                        # Coverage semantics (#386 + #532): every unit whose
                        # review state is ACCOUNTED this pass — adopted-
                        # restored (see units_adopted) plus newly sent. For
                        # "sent this run" only, subtract units_adopted.
                        "units_reviewed": pre_filter_count,
                        "signals_added": summary["signals_applied"],
                        "entry_points_promoted": summary["entry_points_promoted"],
                        "units_touched": summary["units_touched"],
                        # #345 (wave r1 opus): the resolved promote set is
                        # the run's provenance — two scans under different
                        # sets differ in promotions with byte-identical
                        # step reports otherwise.
                        "promote_set": summary.get("promote_set", []),
                        # #532: adopted units are restored, not re-reviewed —
                        # the resume provenance (they were reviewed; their
                        # signals replay under THIS run's promote set).
                        "units_adopted": reach_stats.get("units_adopted", 0),
                        # #798: how many signals came from the checkpoint
                        # cache — the resume-comparability companion to
                        # signals_skipped_unknown_unit (a resume adopts
                        # cached signals without parsing, so its parse-time
                        # skip count reads 0 BY CONSTRUCTION; this key
                        # explains the zero).
                        "signals_cache_adopted": reach_stats.get(
                            "signals_cache_adopted", 0),
                        "post_filter_units": post_filter_count,
                        "refilter_supported": refilter_supported,
                        # #738: present-only — this re-filter DERIVED the
                        # library seeding from the app-context
                        # classification (the CLI flag was absent). The
                        # artifact must show which mode the run used: the
                        # classification is nondeterministic across runs,
                        # so a consumer comparing two scans of the same
                        # repo needs this marker to explain the coverage
                        # delta.
                        **({"library_mode_derived": True}
                           if _derived_library_mode else {}),
                        # #294: the honest coverage numbers — units_reviewed
                        # counts what was SENT for review, not what was
                        # actually reviewed.
                        "batches_dropped": reach_stats.get("batches_dropped", 0),
                        # #538: the truncation subclass — the diagnosis
                        # lever for the deferred-recovery tracker.
                        "batches_truncated": reach_stats.get("batches_truncated", 0),
                        # #541: the provider-exception class — the coverage
                        # truth the parse-path-only counters missed.
                        "batches_failed": reach_stats.get("batches_failed", 0),
                        # #558: the split-and-retry provenance — the recovery
                        # never silently overwrites the coverage counts.
                        "batches_split_recovered": reach_stats.get(
                            "batches_split_recovered", 0),
                        "batches_split_lost": reach_stats.get(
                            "batches_split_lost", 0),
                        "units_not_reviewed": reach_stats.get("units_not_reviewed", 0),
                        # #599: the summary-write diagnostic. An ARTIFACT
                        # failure, not a coverage gap — must stay OUT of
                        # error_count below: a failed write does not mean
                        # an incomplete review (the pass succeeded, the
                        # per-unit records persist; the persisted summary
                        # alone is degraded). Folding it in would flip the
                        # step to partial wrongly.
                        "checkpoint_summary_write_failures": reach_stats.get(
                            "checkpoint_summary_write_failures", 0),
                        # #602/#798: the skip-class telemetry —
                        # unknown-ID signal occurrences in ACCEPTED
                        # responses (the diagnostic log may carry
                        # discarded attempts; the counter is the
                        # accepted-response metric). A skipped signal is
                        # NOT a coverage failure: error_count stays
                        # dropped+failed batches only. #798: the
                        # validation universe is the DATASET, so a skip
                        # means absent-from-dataset by construction (a
                        # genuine model invention) — the metric IS
                        # batch-geometry-invariant now (the old
                        # cross-half/cross-batch skip class is a real
                        # signal since #798), and adopted units bypassing
                        # parse on resume remains the one exclusion.
                        "signals_skipped_unknown_unit": reach_stats.get(
                            "signals_skipped_unknown_unit", 0),
                        "signals_skipped_unknown_unit_by_class": reach_stats.get(
                            "signals_skipped_unknown_unit_by_class", {}),
                        # #602/#798: the promotable subset — sized at REPORT
                        # time from this run's own promote_set (the promote
                        # gate: kind=entry_point, confidence in promote_set),
                        # never by parse_response (which must stay
                        # policy-free). #798 changed its meaning: the
                        # skipped id is ABSENT FROM THE DATASET by
                        # construction now, so this counts promotable-
                        # class INVENTIONS that could never promote — not
                        # an upper bound on lost promotions (the in-dataset
                        # out-of-batch class it used to bound is carried
                        # as a real signal since #798).
                        "signals_skipped_promotable":
                            _promotable_skip_count(
                                reach_stats.get(
                                    "signals_skipped_unknown_unit_by_class",
                                    {}) or {},
                                summary.get("promote_set") or []),
                        # #798: the apply-time counterpart — how many
                        # signals referenced a unit absent from THIS
                        # dataset (the stale-id class: a checkpoint-adopted
                        # signal replayed against a changed dataset).
                        "signals_dropped_unknown_unit": summary.get(
                            "signals_dropped_unknown_unit", 0),
                        # #541 (the refute round): the #285/#376 partial-
                        # status contract — dropped + failed batches make
                        # the STEP read partial, never success/0/0.
                        "error_count": (reach_stats.get("batches_dropped", 0)
                                        + reach_stats.get("batches_failed", 0)),
                    }
                    # #700: the reach diagnostic the step rows carry —
                    # the dataset's aggregated units_newly_reachable (the
                    # #602 decomposition the reporter already reads at
                    # reporter.py:800), present-only per #602: ABSENT when
                    # the baseline was unmeasurable (the keep-all path,
                    # the no-extras case) — never a fabricated 0.
                    _nr = ((dataset.get("metadata") or {})
                           .get("reachability_filter") or {}).get(
                               "units_newly_reachable")
                    if isinstance(_nr, int) and not isinstance(_nr, bool):
                        ctx.summary["units_newly_reachable"] = _nr
                    ctx.outputs = {"signals_path": signals_path}

                    print(
                        f"  LLM reachability: {summary['signals_applied']} signals, "
                        f"{summary['entry_points_promoted']} new entry points",
                        file=sys.stderr,
                    )
                    if processing_level != "all" and refilter_supported:
                        print(
                            f"  After reachability filter: {post_filter_count} units",
                            file=sys.stderr,
                        )
            except LLMAuthError:
                # The designed abort: bad credentials surface loudly, never
                # degrade into a skip (a silently-skipped reachability pass
                # reads as a clean run to a credential-less user).
                raise
            except Exception as exc:
                # #268 (wave catch): the body mutates result.units_count
                # mid-flow (post-re-filter) BEFORE the dataset persist; a
                # failure in that window left the count describing a dataset
                # that never reached disk. Restore the pre-stage count so the
                # result matches what downstream actually consumes.
                # #516: that restore is correct ONLY when the persist never
                # happened. write_json is atomic, so a persisted dataset IS
                # the post-filter one downstream consumes — restoring the
                # pre count there would describe a dataset that no longer
                # exists on disk. Gate on the persist; record which state
                # won so the step report never reads "no effects" while
                # downstream consumes the re-filtered dataset.
                if not dataset_persisted:
                    result.units_count = pre_llmreach_units_count
                print(
                    f"  WARNING: LLM reachability stage failed: {exc}",
                    file=sys.stderr,
                )
                # Record the crash so the degraded reachability pass is
                # visible in the artifacts, matching the dataset-read guard.
                _record_step_failure(ctx, result, "llm-reachability", exc,
                                     dataset_persisted=dataset_persisted)

        collected_step_reports.append(
            _load_step_report(output_dir, "llm-reachability")
        )
    else:
        _record_skip(result, "llm-reachability", "not_requested")
    print(file=sys.stderr)

    # ---------------------------------------------------------------
    # Step 3: Enhance (optional)
    # ---------------------------------------------------------------
    if enhance:
        from core.enhancer import enhance_dataset

        print(_step_label("Enhancing dataset..."), file=sys.stderr)

        enhanced_path = os.path.join(output_dir, "dataset_enhanced.json")

        with step_context("enhance", output_dir, inputs={
            "dataset_path": active_dataset_path,
            "analyzer_output_path": parse_result.analyzer_output_path,
            "repo_path": repo_path,
            "mode": enhance_mode,
            "llm": binding_policy_summary(registry, "enhance"),
        }) as ctx:
            # Enhance is OPTIONAL: a failure here must not discard the completed
            # parse work. Catch-and-continue (matching app-context /
            # llm-reachability), since step_context re-raises otherwise.
            try:
                enhance_result = enhance_dataset(
                    dataset_path=active_dataset_path,
                    output_path=enhanced_path,
                    analyzer_output_path=parse_result.analyzer_output_path,
                    repo_path=repo_path,
                    mode=enhance_mode,
                    registry=registry,
                    workers=workers,
                    backoff_seconds=backoff_seconds,
                    # checkpoint_path auto-derived from output_path
                    # #213: --limit bounds the enhance phase too — the
                    # scan's cheapest-mode flag must bound the run's spend,
                    # and enhance is a high-volume per-unit LLM phase. NOTE
                    # the ordering trade-off (deliberate, per the issue's
                    # ruling): a limited run selects units BEFORE the
                    # enhancer writes security_classification, so analyze's
                    # classification-priority re-sort no-ops on the
                    # pre-limited set — bounded runs choose cost-bound over
                    # classification-priority coverage. (LLM reachability
                    # stays unbounded: it needs the full corpus.)
                    limit=limit,
                )

                ctx.summary = {
                    "units_enhanced": enhance_result.units_enhanced,
                    "error_count": enhance_result.error_count,
                    "classifications": enhance_result.classifications,
                    "mode": enhance_mode,
                    # #611: the three-bucket identity's own fields
                    "incomplete_count": enhance_result.incomplete_count,
                    "total_units": enhance_result.total_units,
                }
                # #739: a limited run's selection mode, present-only — the
                # report names WHAT the limit selected by, stamped AT THE
                # SLICE SITE over the population the slice actually
                # selected from (the #213 diff-selected subset under
                # diff-mode: a label over the unfiltered corpus could
                # promise a priority the diff-subset selection never
                # used — the T1-r1 F1 catch; the re-read of the dataset
                # is gone with it).
                if limit and getattr(enhance_result, "limit_mode", ""):
                    ctx.summary["limit_mode"] = enhance_result.limit_mode
                    print(f"  Limit {limit}: selection mode "
                          f"{ctx.summary['limit_mode']}", file=sys.stderr)
                if enhance_result.error_summary:
                    ctx.summary["error_summary"] = enhance_result.error_summary
                # #615: the degenerate-exit kind histogram
                if getattr(enhance_result, "incomplete_summary", None):
                    ctx.summary["incomplete_summary"] = \
                        enhance_result.incomplete_summary
                ctx.outputs = {
                    "enhanced_dataset_path": enhance_result.enhanced_dataset_path,
                }

                result.enhanced_dataset_path = enhance_result.enhanced_dataset_path
                active_dataset_path = enhance_result.enhanced_dataset_path

                print(f"  Enhanced: {enhance_result.units_enhanced} units", file=sys.stderr)
                print(f"  Classifications: {enhance_result.classifications}", file=sys.stderr)
                if enhance_result.error_summary:
                    print(f"  Errors: {enhance_result.error_count} ({enhance_result.error_summary})", file=sys.stderr)
            except Exception as e:
                print(f"  WARNING: Enhancement failed: {e}", file=sys.stderr)
                print("  Continuing with the un-enhanced dataset.", file=sys.stderr)
                _record_step_failure(ctx, result, "enhance", e)

        collected_step_reports.append(_load_step_report(output_dir, "enhance"))
    else:
        print(_step_label("Skipping enhancement (--no-enhance)."), file=sys.stderr)
        _record_skip(result, "enhance", "not_requested")
    print(file=sys.stderr)

    # ---------------------------------------------------------------
    # Step 4: Detect (Stage 1)
    # ---------------------------------------------------------------
    from core.analyzer import run_analysis

    print(_step_label("Running vulnerability detection (Stage 1)..."), file=sys.stderr)

    analyze_binding = registry.get("analyze")
    with step_context("analyze", output_dir, inputs={
        "dataset_path": active_dataset_path,
        "model": analyze_binding.model,
        "provider": analyze_binding.provider_name,
        "llm": binding_policy_summary(registry, "analyze"),
        "limit": limit,
    }) as ctx:
        analyze_result = run_analysis(
            dataset_path=active_dataset_path,
            output_dir=output_dir,
            analyzer_output_path=parse_result.analyzer_output_path,
            app_context_path=app_context_path,
            repo_path=repo_path,
            limit=limit,
            registry=registry,
            workers=workers,
            backoff_seconds=backoff_seconds,
        )

        # #718: the not-analyzed census rides the step summary (the
        # step report JSON is what the Go HTML rows and the SARIF
        # invocations read; PRESENT-ONLY — a fully-analyzed scan's
        # summary stays byte-identical, the #602 contract)
        # getattr: 13 existing test files stub run_analysis with
        # duck-typed results that predate the field (the r1-F1 catch: the
        # raw read broke 40 tests); the scanner's own convention for
        # optional result fields
        _na = getattr(analyze_result, "not_analyzed", None)
        ctx.summary = {"not_analyzed": _na} if _na else {}
        ctx.summary.update({
            "total_units": analyze_result.metrics.total,
            "analyzed": analyze_result.metrics.total - analyze_result.metrics.errors,
            # #285 (wave catch): the flat error_count the step-status
            # derivation reads — analyze counts per-unit failures here, not
            # in ctx.errors, so without this key every-unit-errors stayed
            # status="success" (the same false-green shape verify had).
            "error_count": analyze_result.metrics.errors,
            "verdicts": {
                "vulnerable": analyze_result.metrics.vulnerable,
                "bypassable": analyze_result.metrics.bypassable,
                "inconclusive": analyze_result.metrics.inconclusive,
                "protected": analyze_result.metrics.protected,
                "safe": analyze_result.metrics.safe,
                "errors": analyze_result.metrics.errors,
            },
        })
        ctx.outputs = {"results_path": analyze_result.results_path}

    result.results_path = analyze_result.results_path
    result.metrics = analyze_result.metrics
    collected_step_reports.append(_load_step_report(output_dir, "analyze"))
    print(file=sys.stderr)

    # Active results path — may be updated by verify step
    active_results_path = analyze_result.results_path

    # ---------------------------------------------------------------
    # Step 5: Verify (Stage 2) — optional
    # ---------------------------------------------------------------
    has_findings = (
        analyze_result.metrics.vulnerable > 0
        or analyze_result.metrics.bypassable > 0
    )
    # #743 (the T1-r3 catch): the Stage-2 gate's authority is the admission
    # filter (stage2_candidates — the same predicate run_verification
    # applies to its loaded rows), not the raw vulnerable/bypassable count:
    # a scan where Stage 1 marked every unit SAFE has has_findings False
    # while the candidate set is non-empty (the classification-disagreement
    # rows — and #830's claim-carrying inconclusive rows, the same hole on
    # the same rails) — the all-SAFE corpus is the #743 headline shape, so
    # the gate must open for it. This PRE-VERIFY has_findings snapshot gates
    # the verify skip branches; the downstream consumers read the
    # monotone post-verify re-derivation below.
    has_stage2_candidates = False
    if verify and not has_findings:
        from core.verifier import stage2_gate_open
        _rows = read_json(analyze_result.results_path) or {}
        if isinstance(_rows, dict):
            # the fa17 rule: normalize ONCE at every load boundary — a
            # non-dict element inside ``results`` (the trust-boundary
            # class) must not crash the gate read (the T1-r5 F2 catch:
            # defense-in-depth, the sink is proven, the producer is thin)
            normalize_results(_rows, "results")
        has_stage2_candidates = stage2_gate_open(
            analyze_result.metrics,
            _rows.get("results", []) if isinstance(_rows, dict) else [])

    # #621: the verify step stamps the attacker-model descriptor on its
    # result (the summary's server-rendered Methodology reads it verbatim);
    # None on every path that did not run verification.
    attacker_model = None

    if verify and (has_findings or has_stage2_candidates):
        from core.verifier import run_verification

        print(_step_label("Running verification (Stage 2)..."), file=sys.stderr)

        with step_context("verify", output_dir, inputs={
            "results_path": analyze_result.results_path,
            "analyzer_output_path": parse_result.analyzer_output_path,
            "llm": binding_policy_summary(registry, "verify"),
        }) as ctx:
            # Verify is OPTIONAL: a failure here must not discard completed
            # parse/analyze work (step_context re-raises otherwise).
            try:
                verify_result = run_verification(
                    results_path=analyze_result.results_path,
                    output_dir=output_dir,
                    analyzer_output_path=parse_result.analyzer_output_path,
                    app_context_path=app_context_path,
                    repo_path=repo_path,
                    workers=workers,
                    backoff_seconds=backoff_seconds,
                    registry=registry,
                )

                # #300: the shared seven-field construction (the standalone
                # and chained-verify sites in cli.py build the same dict
                # through the same helper, so the three cannot drift).
                ctx.summary = verify_step_summary(verify_result)
                # #302: the same-model note — banner + step summary
                _same_model = same_model_verification_note(
                    registry.get("analyze"), registry.get("verify"))
                if _same_model:
                    ctx.summary["same_model_verification"] = True
                    print(f"  [Note] {_same_model}", file=sys.stderr)
                ctx.outputs = {
                    "verified_results_path": verify_result.verified_results_path,
                }

                active_results_path = verify_result.verified_results_path
                attacker_model = getattr(verify_result, "attacker_model", None)

                print(f"  Confirmed: {verify_result.confirmed_vulnerabilities} vulnerabilities",
                      file=sys.stderr)
                if verify_result.needs_review:
                    print(f"  Needs manual review: {verify_result.needs_review} "
                          f"(verification incomplete)", file=sys.stderr)

                # Update metrics from verified results.
                #
                # PR #69 F5: ONLY genuine Stage-2 disagreements (verdict downgraded)
                # fold into ``safe``. Findings whose verification could not COMPLETE
                # (``needs_review``) or that errored (``error_count``) must NOT inflate
                # ``safe`` — they are preserved Stage-1 potential vulnerabilities
                # awaiting manual review. Errors stay in the ``errors`` bucket.
                result.metrics = _post_verify_metrics(
                    analyze_result.metrics, verify_result)
                # #726 (r3-F2): the stage label's producer is set WITH the
                # metrics it describes — never before them (an exception in
                # between would label analyze-stage counts as post-verify)
                result.verified_results_path = verify_result.verified_results_path
            except Exception as e:
                print(f"  WARNING: Verification failed: {e}", file=sys.stderr)
                print("  Continuing with unverified Stage 1 results.", file=sys.stderr)
                _record_step_failure(ctx, result, "verify", e)

        collected_step_reports.append(_load_step_report(output_dir, "verify"))
    elif verify and not has_findings:
        print(_step_label("Skipping verification (no vulnerable findings)."),
              file=sys.stderr)
        _record_skip(result, "verify", "no_candidates")
    else:
        print(_step_label("Skipping verification (--no-verify or not requested)."),
              file=sys.stderr)
        _record_skip(result, "verify", "not_requested")
    # #743 (the T1-r4 consequence + the T1-r5 F1 correction): has_findings
    # above is the PRE-VERIFY Stage-1 snapshot — it gates the verify skip
    # branches. The DOWNSTREAM consumers (dynamic-test at Step 7's
    # decision, the report step's disclosures) must see the POST-VERIFY
    # truth MONOTONE-OR-ed onto the snapshot: a widened-gate scan (the
    # 0-positive corpus) whose Stage 2 upgrades a row leaves the
    # post-verify metrics carrying it, and a Stage-1-True scan must NEVER
    # lose its gates (the #69 F4/F5 fail-safe: an unverified or errored
    # row is DISCLOSURE_ELIGIBLE — a naive re-derivation from the
    # post-verify count alone flips True→False on the
    # verify-succeeded-confirmed-none path and skips the disclosure
    # fail-safe). The ``or`` keeps it a no-op on every pre-existing path.
    has_findings = (
        has_findings
        or result.metrics.vulnerable > 0
        or result.metrics.bypassable > 0
    )
    print(file=sys.stderr)

    # ---------------------------------------------------------------
    # #799: the dynamic-test DECISION — made BEFORE the pipeline output is
    # built. Every knowable skip class (not_requested / no_candidates /
    # docker_unavailable) is recorded at its source so Step 6's build
    # carries the true skipped set; the human summary reads
    # pipeline_output.json (not scan.report.json) and the LLM faithfully
    # renders whatever array it is given — a skip recorded after the
    # build ships a "No steps were skipped." falsehood in the deliverable
    # while the machine artifacts disagree about the same fact. Only the
    # RUN branch is deferred to Step 7 below; its attempted-run `failed`
    # class (the one class unknowable here) REBUILDS the output after the
    # attempt.
    _dt_will_run = False
    if not dynamic_test:
        _record_skip(result, "dynamic-test", "not_requested")
    elif not has_findings:
        _record_skip(result, "dynamic-test", "no_candidates")
    elif not shutil.which("docker"):
        _record_skip(result, "dynamic-test", "docker_unavailable")
    else:
        _dt_will_run = True

    # #714 (the #799 pattern, the report step's twin): the report-step
    # skip decision is knowable BEFORE the Step-6 build — hoist it so the
    # skipped set the human summary reads (pipeline_output.json) carries
    # it. Previously the "not_requested" record was made AFTER the build
    # (Step 8's else branch), so the file said "No steps were skipped"
    # while scan.report.json disagreed — the machine artifacts contradicted
    # each other about the same fact.
    if not generate_report:
        _record_skip(result, "report", "not_requested")

    # ---------------------------------------------------------------
    # Step 6: Build pipeline_output.json
    # ---------------------------------------------------------------
    from core.reporter import build_pipeline_output

    print(_step_label("Building pipeline_output.json..."), file=sys.stderr)

    pipeline_output_path = os.path.join(output_dir, "pipeline_output.json")

    # #799: one builder closure, TWO call sites — the Step-6 build and the
    # Step-7 failed-attempt rebuild (the only late skip class).
    def _build_pipeline_output_file():
        return build_pipeline_output(
            results_path=active_results_path,
            output_path=pipeline_output_path,
            repo_name=repo_name or os.path.basename(repo_path),
            repo_url=repo_url,
            commit_sha=commit_sha,
            language=result.language,
            # #304: an absent context is UNKNOWN, not a fabricated web_app —
            # the deliverable must never present a guess as an observation.
            application_type=(
                app_context_path and _read_app_type(app_context_path)
            ) or "unknown",
            processing_level=processing_level,
            step_reports=collected_step_reports,
            context_source=result.context_source,
            threat_model_sha256=result.threat_model_sha256,
            threat_model_warnings=result.threat_model_warnings,
            # #322: the manual-override receipt fields reach the deliverable.
            manual_exclusions=getattr(result, "manual_exclusions", None),
            manual_override_warnings=list(
                getattr(result, "manual_override_warnings", []) or []),
            manual_override_filename=getattr(
                result, "manual_override_filename", "") or "",
            # #956: the rejected-override note reaches the deliverable beside the
            # loaded-override receipts
            ignored_override_files=list(
                getattr(result, "ignored_override_files", []) or []),
            # #307: the CHANGELOG-claimed coverage fields reach the
            # deliverable (the report generator and dynamic tester read
            # only this file).
            per_language=result.per_language,
            parse_errors=result.parse_errors,
            excluded_languages=result.excluded_languages,
            degraded=result.degraded,
            # #600: the discovery block — re-derived from the same on-disk
            # scan artifacts (idempotent).
            coverage=_collect_coverage(result),
            discovery=_collect_discovery(_probe_from_result(result)),
            # #799: the skipped set the human summary renders — the
            # dynamic-test decision was made BEFORE this build; the
            # attempted-run failed class rebuilds via this same closure.
            skipped_steps=list(result.skipped_steps),
            skipped_step_reasons=dict(result.skipped_step_reasons),
            # #621: the attacker-model descriptor the verify step stamped —
            # present-only (None when verify never ran stays absent).
            attacker_model=attacker_model,
        )

    with step_context("build-output", output_dir, inputs={
        "results_path": active_results_path,
    }) as ctx:
        # #799 + #714: the closure carries the true skipped set — BOTH the
        # dynamic-test AND the report-step decisions were made BEFORE this
        # build (see the #799/#714 hoists above), so every knowable skip
        # class is in the file the summary reads; the attempted-run
        # `failed` class (Step 7) rebuilds via the same closure. No skip
        # class is post-build anymore.
        _build_pipeline_output_file()

        ctx.outputs = {"pipeline_output_path": pipeline_output_path}

    result.pipeline_output_path = pipeline_output_path
    collected_step_reports.append(_load_step_report(output_dir, "build-output"))
    print(file=sys.stderr)

    # ---------------------------------------------------------------
    # Step 7: Dynamic Test (optional, off by default)
    # ---------------------------------------------------------------
    # #799: the DECISION was hoisted above the Step-6 build (every knowable
    # skip class recorded at its source); this block only ACTS on it — the
    # run branch, or the skip line for the recorded reason. The skip
    # records themselves are NOT repeated here.
    if _dt_will_run:
        from core.dynamic_tester import run_tests

        print(_step_label("Running dynamic tests (Docker)..."), file=sys.stderr)

        with step_context("dynamic-test", output_dir, inputs={
            "pipeline_output_path": pipeline_output_path,
            "llm": binding_policy_summary(registry, "dynamic_test"),
        }) as ctx:
            # Dynamic test is OPTIONAL: a failure here must not discard
            # completed work (step_context re-raises otherwise).
            try:
                dt_result = run_tests(
                    pipeline_output_path=pipeline_output_path,
                    output_dir=output_dir,
                    registry=registry,
                    # #521: the declared-runtime channel — the scanned
                    # repo's root, so the derivation reads the TARGET's
                    # manifests (the dead-input fix; the scan entry
                    # previously omitted it).
                    repo_path=repo_path,
                )

                ctx.summary = dynamic_test_step_summary(dt_result)
                ctx.outputs = {
                    "results_json_path": dt_result.results_json_path,
                    "results_md_path": dt_result.results_md_path,
                }

                result.dynamic_test_path = dt_result.results_json_path

                print(f"  Dynamic test: {dt_result.confirmed} confirmed, "
                      f"{dt_result.not_reproduced} not reproduced", file=sys.stderr)
            except Exception as e:
                print(f"  WARNING: Dynamic test failed: {e}", file=sys.stderr)
                print("  Continuing without dynamic-test results.", file=sys.stderr)
                _record_step_failure(ctx, result, "dynamic-test", e)
                # #799: the failed attempt is the ONE skip class the Step-6
                # build could not know — REBUILD the output through the same
                # closure so this late skip reaches the file the human
                # summary reads (the same "No steps were skipped" falsehood
                # would ship otherwise). The rebuild is BEST-EFFORT (r1-F3):
                # a raise here (disk full, a permission flip) must not turn
                # an optional step's failure into a scan abort — the Step-6
                # file stays, degrading only the failed class to the
                # pre-#799 state, never worse than base.
                try:
                    _build_pipeline_output_file()
                except Exception as rebuild_exc:
                    print(f"  WARNING: could not rebuild pipeline_output.json "
                          f"after the dynamic-test failure: {rebuild_exc}",
                          file=sys.stderr)

        collected_step_reports.append(
            _load_step_report(output_dir, "dynamic-test"),
        )
    else:
        # the reason was recorded pre-build; only the operator-facing line
        # prints here (the position of the line in the step sequence is
        # unchanged from the pre-#799 flow)
        _dt_reason = result.skipped_step_reasons.get("dynamic-test", "not_requested")
        if _dt_reason == "docker_unavailable":
            print(_step_label("Skipping dynamic test (Docker not found)."),
                  file=sys.stderr)
        elif _dt_reason == "no_candidates":
            print(_step_label("Skipping dynamic test (no findings to test)."),
                  file=sys.stderr)
        else:
            print(_step_label("Skipping dynamic test (not enabled)."),
                  file=sys.stderr)
    print(file=sys.stderr)

    # ---------------------------------------------------------------
    # Step 8: Report (optional)
    # ---------------------------------------------------------------
    if generate_report:
        from core.reporter import generate_summary_report, generate_disclosure_docs

        print(_step_label("Generating reports..."), file=sys.stderr)

        with step_context("report", output_dir, inputs={
            "pipeline_output_path": pipeline_output_path,
            "llm": binding_policy_summary(registry, "report"),
        }) as ctx:
            report_dir = os.path.join(output_dir, "report")
            os.makedirs(report_dir, exist_ok=True)

            summary_path = os.path.join(report_dir, "SUMMARY_REPORT.md")
            disclosures_dir = os.path.join(report_dir, "disclosures")

            outputs = {}

            try:
                # Thread the scan's --llm-config through to the report phase
                # (else it silently falls back to the file's default_llm).
                # #684: thread the SCAN'S validated registry — the report
                # uses the config the scan validated at startup (no disk
                # re-read, no second paid probe mid-scan)
                generate_summary_report(pipeline_output_path, summary_path,
                                        llm_config_name, registry=registry)
                result.summary_path = summary_path
                outputs["summary_path"] = summary_path
                print(f"  Summary: {summary_path}", file=sys.stderr)
            except Exception as e:
                print(f"  WARNING: Summary report failed: {e}", file=sys.stderr)
                ctx.errors.append(f"Summary report: {e}")

            # Only generate disclosures if there are findings
            if has_findings:
                try:
                    generate_disclosure_docs(pipeline_output_path, disclosures_dir,
                                           llm_config_name, registry=registry)
                    outputs["disclosures_dir"] = disclosures_dir
                    print(f"  Disclosures: {disclosures_dir}", file=sys.stderr)
                except Exception as e:
                    print(f"  WARNING: Disclosure docs failed: {e}", file=sys.stderr)
                    ctx.errors.append(f"Disclosure docs: {e}")

            ctx.summary = {"formats_generated": list(outputs.keys())}
            ctx.outputs = outputs

        collected_step_reports.append(_load_step_report(output_dir, "report"))
    else:
        # #714: the skip was recorded pre-build (the #799 hoist twin); only
        # the operator-facing line prints here (the position of the line in
        # the step sequence is unchanged from the pre-#714 flow)
        print(_step_label("Skipping report generation (--no-report)."), file=sys.stderr)
    print(file=sys.stderr)

    # ---------------------------------------------------------------
    # Final: Aggregate scan report
    # ---------------------------------------------------------------
    result.usage = tracking.get_usage()
    result.step_reports = collected_step_reports

    _write_scan_report(output_dir, result, collected_step_reports,
                       repo_path=repo_path)
    _print_summary(result)

    return result


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _count_steps(
    generate_context: bool,
    enhance: bool,
    verify: bool,
    generate_report: bool,
    dynamic_test: bool,
    llm_reachability: bool = False,
) -> int:
    """Count total steps for progress display (always includes parse, detect, build-output)."""
    count = 3  # parse + detect + build-output (always run)
    if generate_context:
        count += 1
    if enhance:
        count += 1
    if verify:
        count += 1
    if generate_report:
        count += 1
    if dynamic_test:
        count += 1
    if llm_reachability:
        count += 1
    return count


def _record_skip(result: ScanResult, step: str, reason: str) -> None:
    """Record that ``step`` was skipped.

    Appends the bare step name to ``result.skipped_steps`` (UNCHANGED behaviour
    — telemetry consumers read this flat list) and ADDITIVELY records the
    disambiguated cause in ``result.skipped_step_reasons`` so distinct causes
    (e.g. verify auto-skip 'no_candidates' vs opt-out 'not_requested') are no
    longer conflated to one bare string.
    """
    result.skipped_steps.append(step)
    result.skipped_step_reasons[step] = reason


def _vulnerable_counts(pipeline_output_path: str) -> dict | None:
    """#726: the confirmed-finding count before and after the report step's
    dedup, cross-referenced.

    All three numbers come from the report step's ``pipeline_output.json``
    ``results`` block (``vulnerable_before_dedup`` / ``vulnerable`` /
    ``deduplicated``) — one population. None when that artifact is missing,
    unreadable, or lacks any of the keys (``--no-report``, a foreign or
    older file) — the key stays absent; nothing is inferred.
    """
    try:
        po = read_json(pipeline_output_path)
    except Exception:
        return None
    results = po.get("results") if isinstance(po, dict) else None
    if not isinstance(results, dict):
        return None
    # ONE population: the report step's confirmed findings before and after
    # the caller/callee dedup, with its own recorded delta. The analyze-stage
    # ``metrics.vulnerable`` is a different population (vulnerable-only,
    # pre-verify — #423) and is never mixed in here; a missing key omits the
    # whole block rather than inventing a delta (the #605 class).
    try:
        triple = {"pre_dedup": results["vulnerable_before_dedup"],
                  "post_dedup": results["vulnerable"],
                  "deduplicated": results["deduplicated"]}
    except KeyError:
        return None
    # #726 (r2-F5): typed values only — a foreign file's strings are not
    # counts and are never re-emitted as such
    if not all(isinstance(v, int) and not isinstance(v, bool) for v in triple.values()):
        return None
    return triple


def _ignored_override_note() -> dict:
    """#956: the loader's record of the override file(s) it found and REJECTED on
    the last ``check_manual_override`` call, shaped for a present-only merge into a
    step summary / the result - ``{}`` when nothing was rejected, so a run with
    nothing to report does not grow the key. Read from the loader (the owner of
    the record) and not from the generated context, which does not exist on the
    failure arm and, on the manual arm, has the key dropped as operator data
    (a rejected OPENANT.md beside a loading OPENANT.json is still a rejection).
    """
    if not HAS_APP_CONTEXT:
        return {}
    noted = list(ignored_override_files() or [])
    return {"ignored_override_files": noted} if noted else {}


def _record_step_failure(ctx, result: ScanResult, step: str, exc: BaseException,
                        **summary_extra) -> None:
    """#726: a step that RAISED and whose failure the scan survived.

    Before #726 every such step was written as ``status: "skipped"`` with
    ``summary: {"skipped": True, "reason": ...}`` — so a hard failure read
    as a skip: the per-step file said skipped, the aggregate ranked it one
    tier below ``partial`` (a skip outranks only success), and the scan
    status followed. The step did not skip — it failed and the scan
    continued — so the step report now reads ``error`` (the status
    ``step_context`` itself assigns to a propagating exception), carries the
    failure in its ``errors`` (the aggregate's error list names it) and in
    its summary (``failed`` / ``continued`` / ``reason``). The bare
    ``skipped_steps`` list still receives the step (the flat list the human
    summary and telemetry read) with the ``failed`` reason beside it.
    """
    ctx.status = "error"
    ctx.errors.append(str(exc))
    ctx.summary = {"failed": True, "continued": True, "reason": str(exc),
                   **summary_extra}
    _record_skip(result, step, "failed")


def _load_step_report(output_dir: str, step: str) -> dict:
    """Load a step report JSON from disk. Returns empty dict on failure."""
    path = os.path.join(output_dir, f"{step}.report.json")
    try:
        parsed = read_json(path)
    except Exception:
        return {"step": step, "status": "unknown"}
    # #726 (r2-F4): a readable file that is not an object (a truncated
    # list, a bare string, null) is no step report either
    if not isinstance(parsed, dict):
        return {"step": step, "status": "unknown"}
    return parsed


def _read_app_type(app_context_path: str) -> str | None:
    """Read application_type from an app context JSON file."""
    try:
        data = read_json(app_context_path)
        return data.get("application_type")
    except Exception:
        return None


# Coverage fields the shared walker (core/repo_walk.py STAT_KEYS) records when it
# refuses a symlink or cannot read a directory. Parsers persist them into their
# per-language scan-result file's ``statistics`` block, NOT into dataset.json —
# so the merge into ``per_language`` never carries them. They are the only signal
# that a scan skipped part of the tree; without them a partially-covered scan of
# a hostile repo looks identical to a clean one. Aggregated here, at report time.
_COVERAGE_COUNT_KEYS = ("symlinks_skipped", "directories_unreadable")
# #307: the DOMINANT exclusion — test files set aside by --skip-tests (on
# by default; 1,346 files on the filing run, larger than every language-
# or threshold-based exclusion combined) — aggregated per language.
_TEST_FILES_SKIPPED_KEY = "test_files_skipped"
# JavaScript's scanner still writes camelCase testFilesSkipped (the same
# naming drift the 2026-08 CHANGELOG fixed for symlinks_skipped) — read it
# as an alias until the parser is renamed.
_TEST_FILES_SKIPPED_ALIASES = (_TEST_FILES_SKIPPED_KEY, "testFilesSkipped")
_COVERAGE_EXAMPLE_KEYS = ("symlink_examples", "unreadable_examples")
# Parsers disagree on the filename: the in-process Python parser writes
# scan_result.json (singular); the subprocess parsers write scan_results.json.
_SCAN_RESULT_FILENAMES = ("scan_result.json", "scan_results.json")
# #600: the discovery-stage fields. Counters are flat; the histogram and
# its examples are per-name MAPPINGS (never coerced through the numeric
# reducer). The JS scanner writes the camelCase count alias.
_DISCOVERY_COUNT_KEYS = ("directories_excluded",)
# shebang_files_detected is PYTHON-ONLY — deliberately NOT in the universal
# set, or every other language reads permanently "missing" (noise that
# dilutes the real gaps); it forwards when present (the read is field-wise).
# #955: the Swift scanner's manifests_skipped (#734) is forwarded field-wise like
# the shebang count - optional because only the Swift scanner instruments it
_DISCOVERY_OPTIONAL_KEYS = ("shebang_files_detected", "manifests_skipped")
_DISCOVERY_MAP_KEYS = ("excluded_dir_names", "excluded_dir_examples")
_DISCOVERY_OVERFLOW_KEY = "excluded_dir_names_overflow"
_DISCOVERY_ALL_FIELDS = (*_DISCOVERY_COUNT_KEYS, *_DISCOVERY_MAP_KEYS,
                        _DISCOVERY_OVERFLOW_KEY, *_DISCOVERY_OPTIONAL_KEYS)


def _read_coverage_stats(dir_path: str) -> dict:
    """Return the coverage keys present in a directory's scan-result file, or {}.

    Reads OUR output artifact, not anything from the scanned repo, so a plain
    read is safe. Only keys that are actually present are returned — absence is
    NOT coerced to zero here, because the caller must distinguish "the parser
    instruments coverage and skipped nothing" (a count key present at 0) from
    "the parser does not instrument coverage at all" (the key absent). Coercing
    absence to 0 is exactly the false-``symlinks_skipped: 0`` assurance this
    aggregation exists to avoid.
    """
    for name in _SCAN_RESULT_FILENAMES:
        candidate = os.path.join(dir_path, name)
        if not os.path.isfile(candidate):
            continue
        try:
            stats = read_json(candidate).get("statistics", {}) or {}
        except Exception:
            return {}
        return {
            k: stats[k]
            for k in (*_COVERAGE_COUNT_KEYS, *_COVERAGE_EXAMPLE_KEYS,
                      *_TEST_FILES_SKIPPED_ALIASES)
            if k in stats
        }
    return {}


def _read_stats_fields(dir_path: str, keys) -> dict:
    """Read the GIVEN statistics fields (present ones only) from a
    directory's scan-result file — the #600 discovery reader (the sibling
    of _read_coverage_stats above; the coverage reader KEEPS its own
    filename-order loop — routing it through this freshness logic would
    change the coverage lane's behavior and is a named follow-up, not
    folded silently here).

    #600 freshness: a REUSED output directory can carry a prior language's
    artifact beside the current one (the singular and plural filenames
    differ by parser); prefer the NEWEST by mtime so a stale file is never
    misattributed to the current language — and an mtime TIE between the
    two is disclosed (read neither) rather than guessed by filename order.
    (The arbitration runs when both filenames are present; a language whose
    parser writes NO scan artifact into a reused directory has no
    current-run file to prefer — the parse-start recency guard is the
    named follow-up, shared with the coverage lane's identical hole.)"""
    candidates = [os.path.join(dir_path, n) for n in _SCAN_RESULT_FILENAMES]
    candidates = [c for c in candidates if os.path.isfile(c)]
    if not candidates:
        return {}
    try:
        mtimes = {os.path.getmtime(c) for c in candidates}
        if len(mtimes) == 1 and len(candidates) > 1:
            # Both artifacts carry the SAME mtime (a reused dir written within
            # one coarse-granularity tick): genuinely ambiguous which language
            # produced which — disclose (read NEITHER) rather than guess by
            # filename order.
            return {}
        newest = max(candidates, key=os.path.getmtime)
        stats = read_json(newest).get("statistics", {}) or {}
        return {k: stats[k] for k in keys if k in stats}
    except (OSError, TypeError, ValueError, AttributeError):
        # #600 review: a candidate vanishing between isfile and getmtime,
        # or a non-dict statistics value — telemetry must never abort a
        # successful parse step; disclose (no data) instead of guessing.
        return {}


def _language_scan_dirs(result: ScanResult) -> list[tuple[str, str]]:
    """``(language, scan-output-dir)`` pairs to probe for coverage.

    Multi-language runs carry a per-language ``output_dir`` in ``per_language``;
    the single-language passthrough writes straight into ``result.output_dir``
    with an empty ``per_language``. Both are normalised to the same pair list so
    coverage is attributable to a named language either way.
    """
    pairs: list[tuple[str, str]] = []
    for lang, spec in (result.per_language or {}).items():
        out = spec.get("output_dir") if isinstance(spec, dict) else None
        pairs.append((lang, out or result.output_dir))
    if not pairs:
        pairs.append((result.language, result.output_dir))
    return pairs


def _collect_coverage(result: ScanResult) -> dict:
    """Aggregate skipped-symlink / unreadable-dir figures across languages.

    A language is "instrumented" iff its scan-result ``statistics`` carries
    at least one coverage COUNT key. This is a presence PROBE, deliberately
    not a hardcoded per-language allowlist: the parser set gains and loses
    coverage instrumentation over time, and a stale allowlist would fail
    dangerously — silently summing a de-instrumented language's absent keys
    as 0, i.e. a false "nothing skipped". The probe fails safe instead: an
    uninstrumented language is disclosed in ``languages_without_coverage_data``
    rather than counted as 0.

    #606: the probe guards the ANY-key-absent case; the PARTIALLY
    instrumented case (a language emitting one coverage key and not
    another) is disclosed PER KEY: each count key's total sums only the
    languages that reported it, and the ``languages_without_{key}_data``
    lists are that total's exclusion set — supersets of
    ``languages_without_coverage_data`` (a fully uninstrumented language is
    missing every key), emitted present-only (a list's ABSENCE means the
    total is complete). The example keys stay merge-only — the absence of
    examples is not a false-zero count. A dangling symlink lands in the
    unreadable path (the stat-OSError branch), not the symlink count.
    """
    counts = {k: 0 for k in _COVERAGE_COUNT_KEYS}
    examples: dict[str, list] = {k: [] for k in _COVERAGE_EXAMPLE_KEYS}
    without_data: list[str] = []
    without_key: dict[str, list[str]] = {k: [] for k in _COVERAGE_COUNT_KEYS}
    test_files: dict[str, int] = {}
    # #307 (review finding): a language may be coverage-instrumented (so it
    # passes the presence probe above) yet skip test files WITHOUT counting
    # them — go/rust/swift/zig today. Counting those as an absent entry
    # would read as "zero skipped"; disclosing them keeps absence ≠ zero.
    no_test_skip_data: list[str] = []
    for lang, d in _language_scan_dirs(result):
        stats = _read_coverage_stats(d)
        # #606: per-key presence disclosure, recorded BEFORE the any-key
        # probe — a language missing ONE key must not be summed as a false
        # zero for it (the any-key probe passes on the keys it DID emit).
        for k in _COVERAGE_COUNT_KEYS:
            if k not in stats:
                without_key[k].append(lang or "unknown")
        if not any(k in stats for k in _COVERAGE_COUNT_KEYS):
            without_data.append(lang or "unknown")
            continue
        # #606: the totals are known-language subtotals — only the
        # languages that REPORTED the key enter the sum.
        for k in _COVERAGE_COUNT_KEYS:
            if k in stats:
                counts[k] += int(stats[k] or 0)
        for k in _COVERAGE_EXAMPLE_KEYS:
            for ex in stats.get(k, []) or []:
                if len(examples[k]) < 5 and ex not in examples[k]:
                    examples[k].append(ex)
        # #307: the test-file exclusion, per language. snake_case first,
        # then the JS camelCase alias; a language that skips test files but
        # reports NO count of them (go/rust/swift/zig today) is DISCLOSED
        # below, never silently counted as zero.
        skipped = None
        for key in _TEST_FILES_SKIPPED_ALIASES:
            v = stats.get(key)
            if isinstance(v, int) and not isinstance(v, bool):
                skipped = v
                break
        if skipped is not None:
            test_files[lang or "unknown"] = skipped
        else:
            no_test_skip_data.append(lang or "unknown")
    return {
        **counts,
        **examples,
        # #307: the dominant exclusion, per-language attributed
        **({_TEST_FILES_SKIPPED_KEY: test_files} if test_files else {}),
        "languages_without_coverage_data": sorted(set(without_data)),
        # #307 (review finding): the languages whose test-file exclusion is
        # UNCOUNTERED — the reader must see that "no entry" means unknown,
        # not zero (the same absence-vs-zero doctrine as the list above).
        **({"languages_without_test_skip_data": sorted(set(no_test_skip_data))}
           if no_test_skip_data else {}),
        # #606: per-key presence disclosure — each count key's total sums
        # only the languages that reported it; these lists are that total's
        # exclusion set, supersets of languages_without_coverage_data.
        # Present-only (the same regime as the #307 test-skip list — NOT
        # the always-present languages_without_coverage_data above): a
        # list's absence means the total is complete. Names are GENERATED
        # from the tuple — do not hand-add siblings here; a tuple entry
        # literally named `coverage` or `test_skip` would collide with the
        # hand-written keys above, and one named like an example key would
        # be shadowed by the **examples merge (both guarded in test_issue606).
        **(
            {f"languages_without_{k}_data": sorted(set(without_key[k]))
             for k in _COVERAGE_COUNT_KEYS if without_key[k]}
        ),
    }


def _fold_camel_alias(stats: dict) -> None:
    """#600: the JS scanner's camelCase count alias supplies the canonical
    spelling only when the canonical is absent; the alias is ALWAYS removed
    (a both-spellings artifact must not leak two keys for one figure).
    Shared by the per-language branch and the single-language passthrough —
    one home, so the two cannot drift."""
    if "directoriesExcluded" in stats:
        if "directories_excluded" not in stats:
            stats["directories_excluded"] = stats["directoriesExcluded"]
        del stats["directoriesExcluded"]


def _probe_from_result(result: ScanResult) -> ScanResult:
    """#600: a probe carrying the result's per-language map for the
    discovery aggregator (the report step reuses the parse step's
    output dirs; no re-derivation of the statistics)."""
    probe = ScanResult(output_dir=result.output_dir,
                       language=result.language or "unknown")
    probe.per_language = result.per_language or {}
    return probe


def _collect_discovery(result: ScanResult) -> dict:
    """#600: the discovery-stage exclusion counters, per language.

    The excluded directories are NAMED, not a bare count: each language
    carries the fields its scanner instruments (the flat counts, the
    name-keyed histogram with entry-relative examples, the overflow
    disclosure, the shebang count) — and the absence doctrine holds at
    TWO granularities: a language with NO discovery field is listed in
    ``languages_without_discovery_data`` (uninstrumented), and a language
    with SOME fields is listed in ``fields_missing_by_language`` for each
    field it lacks (a language carrying the flat count but not the
    histogram is partially instrumented — never summed as if complete).

    Language attribution: the histogram is per language BY CONSTRUCTION —
    the cross-language "total" of the flat count measures prune
    observations, not unique excluded directories, and is only forwarded
    as the per-language flat counts. A FAILED language (``ok`` false or
    a parse error) is disclosed in ``failed_languages`` — its stale
    scan-result file, if any, is never read (a failed parse's artifact
    is not this run's data) and NEVER falls back to another language's.
    """
    per_lang: dict[str, dict] = {}
    without_data: list[str] = []
    missing_fields: dict[str, list[str]] = {}
    failed: list[str] = []
    for lang, spec in (result.per_language or {}).items():
        out = spec.get("output_dir") if isinstance(spec, dict) else None
        ok = spec.get("ok", True) if isinstance(spec, dict) else True
        if not ok:
            # The outcome's own record says the parse failed: disclose,
            # never read its possibly-stale artifact. NOTE the asymmetry:
            # _collect_coverage (above) still reads failed languages' dirs
            # (pre-existing behavior, #606-era); this block deliberately does
            # not — the discovery disclosure is the newer contract, pinned
            # by test. Aligning coverage is its own follow-up, not folded
            # silently here.
            failed.append(lang or "unknown")
            continue
        stats = _read_stats_fields(out or result.output_dir,
                                   _DISCOVERY_ALL_FIELDS +
                                   ("directoriesExcluded",))
        if not stats:
            without_data.append(lang or "unknown")
            continue
        # The camelCase alias (JS) supplies the count only; the histogram
        # stays unknown for that language (disclosed, not zero).
        _fold_camel_alias(stats)
        per_lang[lang or "unknown"] = stats
        absent = [f for f in _DISCOVERY_ALL_FIELDS
                   if f not in stats and f not in _DISCOVERY_OPTIONAL_KEYS]
        if absent:
            missing_fields[lang or "unknown"] = absent
    if not result.per_language:
        # The single-language passthrough (the standalone parse and the
        # single-language scan) writes straight into result.output_dir.
        stats = _read_stats_fields(result.output_dir,
                                   _DISCOVERY_ALL_FIELDS +
                                   ("directoriesExcluded",))
        _fold_camel_alias(stats)
        lang = result.language or "unknown"
        if not stats:
            without_data.append(lang)
        else:
            per_lang[lang] = stats
            absent = [f for f in _DISCOVERY_ALL_FIELDS
                       if f not in stats and f not in _DISCOVERY_OPTIONAL_KEYS]
            if absent:
                missing_fields[lang] = absent
    block: dict = {"per_language": per_lang}
    if without_data:
        block["languages_without_discovery_data"] = sorted(set(without_data))
    if missing_fields:
        block["fields_missing_by_language"] = missing_fields
    if failed:
        block["failed_languages"] = sorted(set(failed))
    return block

def _step_token_usage(sr: dict) -> dict:
    """Return a step report's ``token_usage`` block when it is a dict, else ``{}``."""
    tu = sr.get("token_usage")
    return tu if isinstance(tu, dict) else {}


def _sum_dropped_block_kinds(step_reports) -> dict[str, int]:
    """#697: sum the per-kind dropped-block counts across the step reports'
    own ``token_usage["dropped_block_kinds"]`` blocks.

    Each step's block carries its own per-kind DELTA (step_report.py), so
    the sum is the scan's total. Present-only: a scan whose steps dropped
    nothing yields ``{}`` and the aggregate ``token_usage`` keeps exactly
    the pre-#697 keys (byte-identical healthy artifacts).
    """
    out: dict[str, int] = {}
    for sr in step_reports:
        dropped = _step_token_usage(sr).get("dropped_block_kinds")
        if not isinstance(dropped, dict):
            continue
        for kind, n in dropped.items():
            out[kind] = out.get(kind, 0) + int(n)
    return dict(sorted(out.items()))


def _write_scan_report(
    output_dir: str,
    result: ScanResult,
    step_reports: list[dict],
    *,
    repo_path: str,
) -> str:
    """Write ``scan.report.json`` — the aggregate report for the full pipeline.

    ``repo_path`` is the scan target, threaded by the caller (absolutized
    once at the top of ``scan_repository``) and written verbatim under
    ``inputs.repo_path`` — never re-``abspath``'d or relativized — matching
    the per-step reports that carry the key (the parse step's, the
    app-context step's, the enhance step's).
    """
    # #726 (r2-F4): a report that is not an object at all is the unknown
    # marker — never a crash in the aggregate, and named so the operator
    # can find the file
    def _normalized(i: int, sr) -> dict:
        if not isinstance(sr, dict):
            return {"step": f"<unreadable #{i}>", "status": "unknown"}
        # (r3-F1) an object without a usable step name is named here too, so
        # every list built below (steps_unknown especially) holds strings
        if not isinstance(sr.get("step"), str) or not sr.get("step"):
            sr = dict(sr)
            sr["step"] = f"<unnamed #{i}>"
        return sr

    step_reports = [_normalized(i, sr) for i, sr in enumerate(step_reports)]
    total_cost = sum(sr.get("cost_usd", 0) for sr in step_reports)
    total_duration = sum(sr.get("duration_seconds", 0) for sr in step_reports)
    # #285: aggregate the per-step status and errors — the scan report must
    # be at least as informative as the per-step files it summarises.
    # #420 (wave r1, fable+opus): "interrupted" ranks with the failure
    # class — the .get(..., 0) default silently ranked it as success, and
    # the aggregate scan status fed to the envelope stayed green.
    _STATUS_RANK = {"success": 0, "skipped": 1, "partial": 2, "error": 3,
                    "interrupted": 4}
    # #726: a step report that is MISSING (``_load_step_report``'s
    # "unknown") or that carries no status key used to rank 0 — the same
    # tier as success — so absent evidence read as a clean scan. It now
    # ranks with the failure class: a step that ran but left no readable
    # report is a failure of the evidence, never a success. (A report
    # written by step_context always carries a status; only a missing or
    # corrupt file reaches this branch.)
    _STATUS_RANK["unknown"] = _STATUS_RANK["error"]
    def _report_status(sr: dict) -> str:
        # the status as the fold reads it: a missing key (or a report that is
        # not an object at all) reads "unknown"
        if not isinstance(sr, dict):
            return "unknown"
        return str(sr.get("status") or "unknown").lower()

    def _status_is_unknown(sr: dict) -> bool:
        # missing, status-less, or outside the vocabulary (a corrupt or
        # foreign file): the evidence is not interpretable
        _s = _report_status(sr)
        return _s == "unknown" or _s not in _STATUS_RANK

    _worst_status = "success"
    for sr in step_reports:
        _st = _report_status(sr)
        # The aggregate's vocabulary stays CLOSED and the fold monotonic:
        # an uninterpretable step report ranks at the failure tier AND is
        # adopted as "error" — never as the raw string (which would rank 0
        # on the next comparison and let a later "skipped" overwrite it).
        # steps_unknown below names these steps.
        if _status_is_unknown(sr):
            _st = "error"
        if _STATUS_RANK[_st] > _STATUS_RANK.get(_worst_status, 0):
            _worst_status = _st
    _all_errors = [e for sr in step_reports if isinstance(sr, dict)
                   for e in (sr.get("errors") if isinstance(sr.get("errors"), list) else [])]
    # #742: the per-step incomplete counts (step summaries carrying
    # ``incomplete_count > 0``), for the present-only ``steps_incomplete``
    # surfacing beside the aggregate status below — the same well-typed
    # int the step_report derivation degrades ``partial`` on.
    _steps_incomplete = {}
    for _sr in step_reports:
        _ic = (_sr.get("summary") or {}).get("incomplete_count")
        if isinstance(_ic, int) and _ic > 0:
            _steps_incomplete[str(_sr.get("step"))] = _ic
    # #718 (the r1-F7 catch): the not-analyzed census for the AGGREGATE —
    # the analyze step report's own census (the merged shape: the
    # enhance-side inherited drops + the analyzer's own), validated by the
    # reader so a hostile step summary never fabricates a count.
    # Present-only: a fully-analyzed scan's scan.report.json stays
    # byte-identical.
    _scan_census = {}
    for _sr in step_reports:
        if str(_sr.get("step")) == "analyze":
            _scan_census = census_from_step_summary(_sr.get("summary") or {})
    total_input = sum(
        _step_token_usage(sr).get("input_tokens", 0) or 0 for sr in step_reports
    )
    total_output = sum(
        _step_token_usage(sr).get("output_tokens", 0) or 0 for sr in step_reports
    )
    # #626/PR#661 hunt F3: the per-step cache deltas (step_report.py writes
    # them present-only under these names) and the cache-unpriced model ids.
    # Both were absent from the rebuild, so the scan-level artifact lost the
    # cache token volume AND the attribution for a cache-only incompleteness.
    _cache_read = sum(
        _step_token_usage(sr).get("cache_read", 0) or 0
        for sr in step_reports
    )
    _cache_write = sum(
        _step_token_usage(sr).get("cache_write", 0) or 0
        for sr in step_reports
    )
    # #697: the per-kind dropped-block counts summed across the step
    # reports' own token_usage blocks (present-only — a scan whose steps
    # dropped nothing keeps its aggregate shape byte-identical).
    _dropped_kinds = _sum_dropped_block_kinds(step_reports)

    _unpriced_cache = {
        m for sr in step_reports
        for m in (_step_token_usage(sr).get("unpriced_cache_models") or [])
    }

    # #285: carry the derived status/errors onto the ScanResult so the
    # envelope and downstream consumers see the degraded scan.
    result.scan_status = _worst_status
    result.scan_errors = _all_errors
    # #726: the vulnerable count at both stages (the cross-reference rides
    # the scan report summary and the envelope; present-only)
    _counts = _vulnerable_counts(result.pipeline_output_path or os.path.join(output_dir, "pipeline_output.json"))
    result.vulnerable_counts = _counts
    result.steps_unknown = [sr.get("step") for sr in step_reports if _status_is_unknown(sr)]
    scan_report = StepReport(
        step="scan",
        status=_worst_status,
        errors=_all_errors,
        summary={
            "units_count": result.units_count,
            "language": result.language,
            "metrics": result.metrics.to_dict(),
            # #726: a step counts as COMPLETED only when its own report
            # says so (success or partial). Before, every step report was
            # listed here — including the skipped and the failed ones the
            # scan continued past — so a skipped app-context step appeared
            # in both steps_completed and steps_skipped. A skipped or
            # failed step now appears in steps_skipped only (with its
            # reason beside it); an unknown (missing report) step appears
            # in neither list and is named in steps_unknown.
            "steps_completed": [sr.get("step") for sr in step_reports
                                if _report_status(sr) in ("success", "partial")],
            "steps_skipped": result.skipped_steps,
            # ADDITIVE / non-breaking: disambiguated skip cause per step.
            # `steps_skipped` above stays a flat bare list (consumers read it).
            "steps_skipped_reasons": result.skipped_step_reasons,
            # #726: the steps whose report is missing, unreadable or carries
            # no recognized status (present-only — a scan with every report
            # on disk carries no key)
            **({"steps_unknown": [sr.get("step") for sr in step_reports if _status_is_unknown(sr)]}
               if any(_status_is_unknown(sr) for sr in step_reports) else {}),
            # #726: the stage of the vulnerable count. summary.metrics is the
            # analyze-stage count BEFORE the report step's caller/callee
            # dedup; the post-dedup finding count lives in pipeline_output.json
            # (results.vulnerable, with results.vulnerable_before_dedup and
            # results.deduplicated). A reader of the envelope's metrics now
            # sees which number it holds and where the other one is.
            # #726: ONE producer for the stage label (ScanResult.metrics_stage) —
            # derived from the run: after a completed verify, metrics holds the
            # Stage-2 confirmed counts, not the analyze-stage verdicts
            "metrics_stage": result.metrics_stage()[0],
            "vulnerable_count_stage": result.metrics_stage()[1],
            **({"vulnerable_counts": _counts}
               if _counts else {}),
            # #742: WHAT was incomplete, next to the degraded status — a
            # step whose summary carried ``incomplete_count > 0`` (the
            # enhancer's iteration-limit discard class, #730) surfaces its
            # count here so the aggregate names the degraded dimension, not
            # only that the worst-per-step rule ranked it. Present-only
            # (added only when at least one step reported incompletes): a
            # clean scan's summary gains no new key — additive/non-breaking
            # for every consumer of the dict.
            **({"steps_incomplete": _steps_incomplete}
               if _steps_incomplete else {}),
            # #718: the not-analyzed census on the aggregate (present-only)
            **({"not_analyzed": _scan_census}
               if _scan_census
               else {}),
            # Multi-language coverage + which path supplied the security model.
            # Previously omitted here, so a merged/degraded scan and a
            # single-language clean one produced indistinguishable reports.
            "languages": result.languages,
            "language_stats": result.language_stats,
            "per_language": result.per_language,
            "parse_errors": result.parse_errors,
            "excluded_languages": result.excluded_languages,
            "degraded": result.degraded,
            "context_source": result.context_source,
            # #303: WHICH checkout produced this scan — the parent's resolved
            # openant-core root. The shared venv's editable .pth is
            # re-pointable by a concurrent session mid-scan; the children
            # now resolve explicitly (utilities/child_interp.py), and this
            # record makes any residual skew detectable after the fact.
            # RELATIVIZED when under the user's home: this key is the tool's
            # INSTALL path (incidental disclosure, typically under home) — a
            # different contract from inputs.repo_path (#613), which is the
            # scan's primary INPUT and is recorded raw absolute exactly like
            # every per-step report. Relativizing here limits incidental
            # install-path disclosure; it does not make the report share-safe
            # (the outputs block carries raw artifact paths too).
            "openant_core_path": _relativize_home(str(resolved_core_path())),
            # R5: provenance of a repo-supplied threat model. sha is absent (key
            # omitted) when no threat model was loaded — never the empty hash.
            **(
                {"threat_model_sha256": result.threat_model_sha256}
                if result.threat_model_sha256
                else {}
            ),
            "threat_model_warnings": result.threat_model_warnings,
            # #322 (wave r3): the manual-override receipt in scan.report.json
            # too (the R5 pattern; the threat-model analogues are here).
            # Present-only: None/empty stays absent.
            **(
                {"manual_exclusions": result.manual_exclusions}
                if result.manual_exclusions is not None
                else {}
            ),
            **(
                {"manual_override_warnings": list(result.manual_override_warnings or [])}
                if result.manual_override_warnings
                else {}
            ),
            **(
                {"ignored_override_files": list(result.ignored_override_files or [])}
                if getattr(result, "ignored_override_files", [])
                else {}
            ),
            **(
                {"manual_override_filename": result.manual_override_filename}
                if result.manual_override_filename
                else {}
            ),
            # Aggregate of what the walker refused (symlinks) or could not read
            # (directories), summed across languages from each scan-result file.
            "coverage": _collect_coverage(result),
            # #600: the discovery block beside coverage — the serialization
            # contract names scan.report.json one of the operator's two
            # artifacts; idempotent re-derivation from the same on-disk scan
            # artifacts (the Step-6 bridge reads them too).
            "discovery": _collect_discovery(_probe_from_result(result)),
        },
        # #613: the actual scan target — the caller-threaded, caller-absolutized
        # repo path, written verbatim like every per-step inputs.repo_path (the
        # parse report carries the same value in this directory). NOT the
        # output directory: the old line fabricated the input from the output
        # state, and its cwd-substring "relativizer" corrupted values outright.
        inputs={"repo_path": repo_path},
        outputs={
            "dataset_path": result.dataset_path,
            "enhanced_dataset_path": result.enhanced_dataset_path,
            "results_path": result.results_path,
            "verified_results_path": result.verified_results_path,
            "pipeline_output_path": result.pipeline_output_path,
            "summary_path": result.summary_path,
            "dynamic_test_path": result.dynamic_test_path,
        },
        cost_usd=round(total_cost, 6),
        duration_seconds=round(total_duration, 2),
        token_usage={
            "input_tokens": total_input,
            "output_tokens": total_output,
            "total_tokens": total_input + total_output,
            # #626/PR#661 hunt F3: the cache line items are real traffic
            # and the rebuild dropped them, so the operator's aggregate read
            # 11 000 tokens for a step that moved 101 000. Summed across the
            # step reports under the step reports' own key names, present-only
            # (a no-cache scan's token_usage keeps exactly the three keys
            # above). Deliberately NOT folded into input_tokens/total_tokens:
            # the uncached/cached split is the billing-reconciliation shape
            # the tracker, the call record and UsageInfo all keep (#626).
            **({"cache_read": _cache_read} if _cache_read else {}),
            **({"cache_write": _cache_write} if _cache_write else {}),
            # #216: the aggregate rebuilds token_usage from the step
            # reports — OR-aggregate the incomplete-cost marker across them
            # (a rebuild must not drop the advisory).
            #
            # PR#661 hunt F3: ``unpriced_cache_models`` is OR-aggregated the
            # same way. It was dropped here, one hop downstream of the
            # F661-2 fix that added it to the step report, so a
            # cache-only-incomplete scan shipped
            # {"cost_incomplete": true, "unpriced_models": []} — incomplete
            # with NO model named, the exact shape F661-2 deleted upstream.
            # The e2e harness reads this artifact and printed
            # "cost INCOMPLETE — unpriced: [unknown]" for it. Present-only,
            # so a #216-only incomplete scan is byte-identical to before.
            **({
                "cost_incomplete": True,
                "unpriced_models": sorted({m for sr in step_reports
                                           for m in (_step_token_usage(sr)
                                                     .get("unpriced_models") or [])}),
                **({"unpriced_cache_models": sorted(_unpriced_cache)}
                   if _unpriced_cache else {}),
            } if any(_step_token_usage(sr).get("cost_incomplete")
                     for sr in step_reports) else {}),
            # #605: the accounting-drop marker OR-aggregates across the step
            # reports the same way — a silently-dropped accounting failure
            # must not vanish at the scan level either.
            **({"accounting_error": True}
               if any(_step_token_usage(sr).get("accounting_error")
                      for sr in step_reports) else {}),
            # #697: the dropped-block per-kind counts SUM across the step
            # reports (each step's token_usage carries its own per-kind
            # DELTA — the sum is the scan's total, present-only so a clean
            # scan's token_usage keeps exactly the pre-#697 keys).
            **({"dropped_block_kinds": _dropped_kinds}
               if _dropped_kinds else {}),
        },
    )

    path = scan_report.write(output_dir)
    print(f"[Scan] Aggregate report: {path}", file=sys.stderr)
    return path


def _print_banner(
    repo_path: str,
    output_dir: str,
    language: str,
    processing_level: str,
    verify: bool,
    generate_context: bool,
    enhance: bool,
    enhance_mode: str,
    generate_report: bool,
    dynamic_test: bool,
    workers: int = 8,
    backoff_seconds: int = 30,
) -> None:
    """Print the scan configuration banner."""
    print("=" * 60, file=sys.stderr)
    print("OPENANT SCAN", file=sys.stderr)
    print("=" * 60, file=sys.stderr)
    print(f"  Repository:    {repo_path}", file=sys.stderr)
    print(f"  Output:        {output_dir}", file=sys.stderr)
    print(f"  Language:      {language}", file=sys.stderr)
    print(f"  Level:         {processing_level}", file=sys.stderr)
    print(f"  Enhance:       {enhance} ({enhance_mode})", file=sys.stderr)
    print(f"  Verify (S2):   {verify}", file=sys.stderr)
    print(f"  App context:   {generate_context}", file=sys.stderr)
    print(f"  Report:        {generate_report}", file=sys.stderr)
    print(f"  Dynamic test:  {dynamic_test}", file=sys.stderr)
    workers_label = f"{workers} (parallel)" if workers > 1 else "1 (sequential)"
    print(f"  Workers:       {workers_label}", file=sys.stderr)
    print(f"  Rate backoff:  {backoff_seconds}s", file=sys.stderr)
    print("=" * 60, file=sys.stderr)
    print(file=sys.stderr)


def _print_summary(result: ScanResult) -> None:
    """Print the final scan summary."""
    print("=" * 60, file=sys.stderr)
    print("SCAN COMPLETE", file=sys.stderr)
    print("=" * 60, file=sys.stderr)
    print(f"  Units analyzed: {result.metrics.total}", file=sys.stderr)
    # #718 B1 (the PR#890 review catch): the not-analyzed census rides the
    # line it qualifies. "Units analyzed: N" alone made a scan that dropped
    # units (the diff filter, --limit truncation, the per-reason error
    # buckets) read IDENTICAL to a scan of N units analyzed in full — the
    # issue's own falsifier, on the surface it names first ("the scan
    # status"). The counts are the ANALYZE step report's own census, read
    # back through the validating reader (a hostile/hand-edited step
    # summary never fabricates a count), and the wording is the human
    # summary's. PRESENT-ONLY: a fully-analyzed scan prints no line, so a
    # clean run's terminal output stays byte-identical (the #602 contract).
    _census = {}
    for _sr in (result.step_reports or []):
        if isinstance(_sr, dict) and str(_sr.get("step")) == "analyze":
            _census = census_from_step_summary(_sr.get("summary") or {})
    _census_line = format_census_human(_census)
    if _census_line:
        print(f"  Not analyzed:   {_census_line}", file=sys.stderr)
    print(f"  Vulnerable:     {result.metrics.vulnerable}", file=sys.stderr)
    print(f"  Bypassable:     {result.metrics.bypassable}", file=sys.stderr)
    print(f"  Protected:      {result.metrics.protected}", file=sys.stderr)
    print(f"  Safe:           {result.metrics.safe}", file=sys.stderr)
    print(f"  Inconclusive:   {result.metrics.inconclusive}", file=sys.stderr)
    # PR #69 F5: surface findings whose Stage-2 verification could not complete
    # so they read distinctly from "safe" in the headline summary.
    if result.metrics.needs_review:
        print(f"  Needs review:   {result.metrics.needs_review} "
              f"(verification incomplete)", file=sys.stderr)
    print(f"  Errors:         {result.metrics.errors}", file=sys.stderr)
    if result.metrics.verified:
        # #622: the disagreement split, composed as ONE line — the residual
        # `disagreed` excludes the reclassifications, so the companion must
        # state them (a bare shrinking number is the issue's own failure
        # class) without implying a subset of the figure beside it.
        line = (f"  Verified:       {result.metrics.verified} "
                f"({result.metrics.stage2_agreed} agreed, "
                f"{result.metrics.stage2_disagreed} disagreed to safe")
        if result.metrics.stage2_disagreed_protected:
            line += (f"; {result.metrics.stage2_disagreed_protected} "
                     f"reclassified protected-by-controls")
        print(line + ")", file=sys.stderr)
    # #786: an unpriced model's under-count must not read as a complete
    # figure on the line the operator actually reads.
    from core.tracking import cost_marker
    print(f"  Cost:           ${result.usage.total_cost_usd:.4f}"
          f"{cost_marker(result.usage)}", file=sys.stderr)
    print(f"  Output:         {result.output_dir}", file=sys.stderr)
    if result.skipped_steps:
        # #726: the reason rides every skipped entry — a step that FAILED
        # and was continued past must not read as an opt-out skip
        _labelled = [f"{s_} ({result.skipped_step_reasons.get(s_, 'skipped')})"
                     if result.skipped_step_reasons.get(s_, "skipped") != "not_requested" else s_
                     for s_ in result.skipped_steps]
        print(f"  Skipped:        {', '.join(_labelled)}", file=sys.stderr)
    if result.steps_unknown:
        print(f"  Unknown:        {', '.join(result.steps_unknown)} "
              "(no readable step report)", file=sys.stderr)
    if result.scan_status != "success":
        print(f"  Scan status:    {result.scan_status}", file=sys.stderr)
    if result.usage.total_input_tokens == 0 and result.metrics.errors > 0:
        print("", file=sys.stderr)
        print("  *** No API calls succeeded — repository was NOT analyzed. ***", file=sys.stderr)
        print("  *** Check your API key: openant set-api-key <key>          ***", file=sys.stderr)
    print("=" * 60, file=sys.stderr)
