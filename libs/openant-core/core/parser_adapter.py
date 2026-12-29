"""
Unified parser interface.

Wraps language-specific parsers (Python, JavaScript, Go, C, Ruby, PHP) with
a single function signature that accepts a repo path and returns dataset +
analyzer output.

Each parser is invoked as a subprocess to avoid import conflicts with
sys.path hacks in the original code.
"""

import contextlib
import functools
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

from core.language_registry import (
    extension_map,
    load_registry,
    parser_script_path,
    skip_dirs,
    supported_languages,
)
from core.schemas import ParseResult
from utilities.child_interp import child_interpreter_env
from utilities.file_io import open_utf8, read_json, write_json
from utilities.prune_telemetry import (
    borrowed_guard_record,
    compute_prune_telemetry,
    merge_guard_record,
    orphan_root_retention,
)

# Root of openant-core (where parsers/ lives)
_CORE_ROOT = Path(__file__).parent.parent

# AUTOPATCHER_PARSER_QUIET (additive, opt-in env var -- see
# parsers/python/parse_repository.py's own module docstring on it) is set
# only by Auto Patcher (utilities.autopatcher, via core/patch.py), and only
# outside its own --verbose mode. `openant parse`/`analyze` and standalone
# CLI use never set it, so their console output is completely unaffected by
# the checks below -- this module's wrapper-level "[Parser] Running..."/
# "Auto-detected language:"/"...complete: N units" lines only go quiet for
# Auto Patcher's own default/quiet runs.
def _verbose_parser_output() -> bool:
    return not bool(os.environ.get("AUTOPATCHER_PARSER_QUIET"))


# Presentation-only, additive: while active, a parse_repository() call
# skips its own human-facing "repository analyzed" summary line entirely
# (currently: the Python path's compact summary -- see
# parsers/python/parse_repository.py) instead of repeating it. Used by
# Auto Patcher's Post-Patch Investigation (utilities.autopatcher.
# pipeline.py), which re-parses an isolated, patched copy of the repository
# as an internal implementation detail of its own stage -- not a second
# "repository analyzed" event the terminal should announce. Never affects
# parsing itself, verbose output (AUTOPATCHER_PARSER_QUIET unset already
# shows the complete report for every call, suppressed or not), or any
# return value. A depth counter (not a bool) so nested/re-entrant calls
# degrade safely rather than one inner call's exit clearing an outer one's
# suppression.
_suppress_summary_depth = 0


@contextlib.contextmanager
def suppress_summary_announcement():
    """See module-level comment above. Usage::

        with suppress_summary_announcement():
            parse_repository(repo_path, output_dir)
    """
    global _suppress_summary_depth
    _suppress_summary_depth += 1
    try:
        yield
    finally:
        _suppress_summary_depth -= 1


def _summary_announcement_suppressed() -> bool:
    return _suppress_summary_depth > 0

# JS parser directory (holds its own package.json / node_modules)
_JS_PARSER_DIR = _CORE_ROOT / "parsers" / "javascript"

def detect_languages(repo_path: str) -> dict[str, int]:
    """Count source files per language.

    This is the multi-language primitive. ``detect_language`` wraps it for the
    single-language callers, which previously threw the count map away — a repo
    that is 60% Go and 40% TypeScript was scanned as a Go repo, and the absence
    of the TypeScript was never reported anywhere.

    Directories named in ``skip_dirs`` are PRUNED rather than filtered
    per-file. This matches the Go detector's ``filepath.SkipDir`` semantics
    exactly (the two implementations previously disagreed on what "skip"
    meant), and it stops the walk descending into ``node_modules`` at all,
    which is a substantial speedup on JS monorepos.

    Args:
        repo_path: Repository root to walk.

    Returns:
        Mapping of language name → source-file count, ordered by descending
        count with ties broken alphabetically. The ordering is deterministic:
        the previous ``max(counts, key=counts.get)`` returned whichever key
        happened to be first in dict order, and the Go side's randomized map
        iteration meant the two could disagree on a tie for the same repo.

    Raises:
        ValueError: If no supported source files were found. The message is
            preserved verbatim so ``detect_language``'s contract is unchanged.
    """
    extensions = extension_map()
    skipped = skip_dirs()

    counts: dict[str, int] = {}

    for dirpath, dirnames, filenames in os.walk(repo_path):
        # Prune in place so os.walk does not descend into skipped trees.
        dirnames[:] = [d for d in dirnames if d not in skipped]

        for filename in filenames:
            suffix = os.path.splitext(filename)[1].lower()
            lang = extensions.get(suffix)
            if lang is not None:
                counts[lang] = counts.get(lang, 0) + 1

    if not counts:
        raise ValueError(
            f"No supported source files found in {repo_path}. "
            "Supported languages: Python, JavaScript/TypeScript, Go, C/C++, Ruby, PHP, "
            "Zig, Swift, Rust."
        )

    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))


def detect_language(repo_path: str) -> str:
    """Auto-detect the primary (dominant) language of a repository.

    Preserved verbatim in signature and in the ``ValueError`` contract so every
    existing caller and test is unaffected by the multi-language work.

    Returns:
        One of: "python", "javascript", "go", "c", "ruby", "php", "zig"
    """
    return next(iter(detect_languages(repo_path)))


def parse_repository(
    repo_path: str,
    output_dir: str,
    language: str = "auto",
    processing_level: str = "reachable",
    skip_tests: bool = True,
    name: str = None,
    diff_manifest: str | None = None,
    fresh: bool = False,
    library_mode: bool = False,
) -> ParseResult:
    """Parse a repository into an OpenAnt dataset.

    Delegates to the appropriate language-specific parser. Each parser is
    invoked as a subprocess to avoid import path conflicts.

    Args:
        repo_path: Absolute path to the repository to parse.
        output_dir: Directory where dataset.json and analyzer_output.json will be written.
        language: "auto", "python", "javascript", or "go".
        processing_level: "all", "reachable", "codeql", or "exploitable".
        skip_tests: If True, exclude test files from parsing (default: True).
        name: Dataset name override (default: derived from repo path basename).
        fresh: If True, delete existing dataset.json before parsing so all
            units are regenerated from scratch. Only dataset.json is deleted;
            other artifacts in output_dir (e.g. analyzer outputs) are preserved.
        library_mode: If True, seed the public API surface as reachability
            entry points (opt-in, union-only).

    Returns:
        ParseResult with paths to generated files and stats.

    Raises:
        ValueError: If language can't be detected or is unsupported.
        RuntimeError: If the parser subprocess fails.
    """
    repo_path = os.path.abspath(repo_path)
    output_dir = os.path.abspath(output_dir)
    os.makedirs(output_dir, exist_ok=True)

    if fresh:
        dataset_path = os.path.join(output_dir, "dataset.json")
        # Use try/except instead of exists()+remove() to avoid a TOCTOU race
        # if a concurrent --fresh run removes the file between the two calls.
        # Only dataset.json is deleted; other artifacts (analyzer outputs, etc.)
        # in output_dir are preserved.
        try:
            os.remove(dataset_path)
            print("[Parser] --fresh: deleted existing dataset.json", file=sys.stderr)
        except FileNotFoundError:
            pass

    # Detect language if auto
    if language == "auto":
        language = detect_language(repo_path)
        if _verbose_parser_output():
            print(f"  Auto-detected language: {language}", file=sys.stderr)

    # Dispatch to the right parser via the registry.
    try:
        parser = _parser_for(language)
    except KeyError:
        raise ValueError(
            f"Unsupported language: {language}. "
            f"Supported: {', '.join(supported_languages())}"
        ) from None

    result = parser(repo_path, output_dir, processing_level, skip_tests, name, library_mode)

    _maybe_apply_diff_filter(result, output_dir, diff_manifest)
    return result


@dataclass
class LanguageParseOutcome:
    """Result of parsing ONE language during a multi-language fan-out.

    Failures are data, not exceptions, because one broken toolchain must not
    cost the user every other language in the repo.

    Attributes:
        language: Registry language name.
        ok: Whether the parse succeeded.
        output_dir: The per-language directory written to.
        dataset_path: Path to this language's dataset.json, if produced.
        analyzer_output_path: Path to analyzer_output.json, if produced.
        units_count: Units parsed.
        duration_seconds: Wall-clock time for this language.
        error: Failure message, when ``ok`` is False.
        error_type: Coarse failure class, for reporting and triage.
    """

    language: str
    ok: bool
    output_dir: str
    dataset_path: str | None = None
    analyzer_output_path: str | None = None
    units_count: int = 0
    duration_seconds: float = 0.0
    error: str | None = None
    error_type: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def _classify_parse_error(exc: BaseException) -> str:
    """Coarse failure class for a per-language parse error."""
    if isinstance(exc, subprocess.TimeoutExpired):
        return "timeout"
    if isinstance(exc, FileNotFoundError):
        return "missing_dependency"
    if isinstance(exc, OSError):
        return "os_error"
    if isinstance(exc, ValueError):
        return "unsupported_language"
    return "parser_failed"


def parse_repository_multi(
    repo_path: str,
    run_dir: str,
    languages: list[str],
    processing_level: str = "reachable",
    skip_tests: bool = True,
    name: str = None,
    fresh: bool = False,
    library_mode: bool = False,
    strict: bool = False,
) -> list[LanguageParseOutcome]:
    """Parse a repository once per language into per-language directories.

    Every parser writes the SAME flat filenames — ``dataset.json``,
    ``analyzer_output.json``, ``call_graph.json``, ``scan_result(s).json``,
    ``functions.json``, ``pipeline_results.json`` — into whatever output
    directory it is handed. Running two languages into one directory therefore
    means the second silently overwrites the first. Giving each language its own
    ``<run_dir>/<language>/`` is the whole reason this function exists, and it
    matches the layout the Go CLI already assumes via
    ``config.ScanDir(project, sha, language)``.

    **Sequential by design.** This loop must not be parallelised without first
    moving cost tracking off the process-global tracker: ``step_context``
    computes usage deltas against it, and concurrent languages would interleave
    those deltas and silently corrupt every per-step ``cost_usd``. Two further
    reasons: the Python parser runs in-process and mutates ``sys.path``, and
    running six tree-sitter/Node/Go parsers at once on a monorepo is a
    realistic OOM — which would lose every language, the exact outcome the
    partial-success handling below exists to prevent.

    Args:
        repo_path: Repository to parse.
        run_dir: Run root. Per-language output goes in ``<run_dir>/<language>/``.
        languages: Languages to parse, in order.
        processing_level: "all", "reachable", "codeql" or "exploitable".
        skip_tests: Exclude test files.
        name: Dataset name override.
        fresh: Delete each language's existing dataset.json first.
        library_mode: Seed the public API surface as entry points.
        strict: Re-raise the first per-language failure instead of continuing.

    Returns:
        One :class:`LanguageParseOutcome` per requested language, in order.

    Raises:
        ValueError: If ``languages`` is empty.
        RuntimeError: If EVERY language failed, aggregating each error.
    """
    if not languages:
        raise ValueError("parse_repository_multi requires at least one language")

    repo_path = os.path.abspath(repo_path)
    run_dir = os.path.abspath(run_dir)

    outcomes: list[LanguageParseOutcome] = []

    for language in languages:
        output_dir = os.path.join(run_dir, language)
        started = time.monotonic()

        try:
            result = parse_repository(
                repo_path=repo_path,
                output_dir=output_dir,
                language=language,
                processing_level=processing_level,
                skip_tests=skip_tests,
                name=name,
                fresh=fresh,
                library_mode=library_mode,
            )
        except (RuntimeError, subprocess.TimeoutExpired, OSError, ValueError) as exc:
            # Deliberately NOT a bare `except Exception`: a KeyboardInterrupt or
            # MemoryError mid-fan-out must abort the run, not be logged as
            # "this language failed" and then repeated for five more languages.
            outcomes.append(LanguageParseOutcome(
                language=language,
                ok=False,
                output_dir=output_dir,
                duration_seconds=time.monotonic() - started,
                error=str(exc),
                error_type=_classify_parse_error(exc),
            ))
            print(
                f"  [ERROR] {language} parser failed: {exc} — "
                "continuing with remaining languages",
                file=sys.stderr,
            )
            if strict:
                raise
            continue

        outcomes.append(LanguageParseOutcome(
            language=language,
            ok=True,
            output_dir=output_dir,
            dataset_path=result.dataset_path,
            analyzer_output_path=result.analyzer_output_path,
            units_count=result.units_count,
            duration_seconds=time.monotonic() - started,
        ))

    if not any(o.ok for o in outcomes):
        detail = "; ".join(f"{o.language}: {o.error}" for o in outcomes)
        raise RuntimeError(f"All {len(outcomes)} language parser(s) failed. {detail}")

    failed = [o for o in outcomes if not o.ok]
    if failed:
        print(
            f"[Parser] DEGRADED: {len(failed)} of {len(outcomes)} language(s) failed "
            f"({', '.join(o.language for o in failed)}). Results are incomplete.",
            file=sys.stderr,
        )

    return outcomes


def _maybe_apply_diff_filter(
    result: ParseResult,
    output_dir: str,
    diff_manifest: str | None,
) -> None:
    """Apply the diff filter to the dataset on disk if a manifest is provided.

    Annotates every unit with `diff_selected: bool` and rewrites dataset.json.
    Writes stats to {output_dir}/diff_filter.report.json for the step report
    (picked up alongside parse.report.json). If `diff_manifest` is None and
    no default manifest exists in output_dir, this is a no-op so legacy runs
    behave exactly as before.
    """
    # Resolve manifest path: explicit arg wins, else look for the default.
    if diff_manifest is None:
        default = os.path.join(output_dir, "diff_manifest.json")
        if os.path.exists(default):
            diff_manifest = default
    if not diff_manifest:
        return

    from core.diff_filter import apply_diff_filter, load_manifest

    print(f"\n[Diff Filter] Loading manifest from {diff_manifest}", file=sys.stderr)
    manifest = load_manifest(diff_manifest)

    if not os.path.exists(result.dataset_path):
        print(
            f"  [Warning] dataset {result.dataset_path} not found; skipping diff filter",
            file=sys.stderr,
        )
        return

    dataset = read_json(result.dataset_path)
    # Dataset may be a dict with "units" or a raw list.
    if isinstance(dataset, dict):
        units = dataset.get("units", [])
    else:
        units = dataset

    stats = apply_diff_filter(units, manifest)

    write_json(result.dataset_path, dataset)
    # Expose stats on the ParseResult via a side-channel file; the parse
    # step_context reads this when assembling parse.report.json.
    diff_report_path = os.path.join(output_dir, "diff_filter.report.json")
    write_json(diff_report_path, stats.to_dict())

    print(
        f"  Diff filter ({stats.scope}): {stats.selected}/{stats.total} units selected"
        + (f" ({stats.callers_added} added as callers)" if stats.callers_added else "")
        + (f", {stats.fallback_file_match} fell back to file-level" if stats.fallback_file_match else ""),
        file=sys.stderr,
    )


# ---------------------------------------------------------------------------
# Reachability filter (shared by Python path; JS/Go handle it internally)
# ---------------------------------------------------------------------------

# library_seed_ids is now shared in utilities/agentic_enhancer/entry_point_detector.py
# so every parser pipeline (not just Python) can seed the public API. It is loaded
# below via the same importlib path as EntryPointDetector to dodge the heavy
# utilities/__init__ imports.


def apply_reachability_filter(
    dataset: dict,
    output_dir: str,
    processing_level: str,
    extra_entry_points: "set[str] | None" = None,
    library_mode: bool = False,
) -> dict:
    """Filter dataset units to only those reachable from entry points.

    Reads the call_graph.json intermediate file produced by the parser,
    detects entry points, computes reachability via BFS, and removes
    unreachable units from the dataset.

    ``extra_entry_points`` supplements the structurally-detected seed set.
    Pass LLM-promoted unit IDs here so the BFS propagates from them even if
    the structural heuristics missed them.  Any unit that already has
    ``is_entry_point=True`` in the dataset (e.g. set by the LLM reachability
    stage) keeps that flag — this function never demotes it.

    For ``codeql`` and ``exploitable`` levels the reachability filter is
    still applied (it is a prerequisite), but the additional CodeQL /
    LLM-classification filters are not yet wired into the Python path.
    The fallback is fail-safe (the skipped filters are narrowing), and is
    RECORDED, not just printed: the filter metadata carries
    ``level_fallback_warning``, ``requested_processing_level`` and
    ``effective_processing_level`` so the emitted artifact never silently
    claims the requested level (#328).

    Args:
        dataset: The full, unfiltered dataset dict (mutated in place).
        output_dir: Directory containing call_graph.json from the parser.
        processing_level: One of "reachable", "codeql", "exploitable".
        extra_entry_points: Additional unit IDs to seed the BFS (e.g. from LLM).

    Returns:
        The (possibly filtered) dataset dict.
    """
    # Import directly from source files to avoid utilities/__init__.py
    # which pulls in anthropic and other heavy LLM dependencies.
    import importlib.util

    _enhancer_dir = _CORE_ROOT / "utilities" / "agentic_enhancer"

    def _load_module(name, filename):
        spec = importlib.util.spec_from_file_location(name, _enhancer_dir / filename)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    _epd = _load_module("entry_point_detector", "entry_point_detector.py")
    _ra = _load_module("reachability_analyzer", "reachability_analyzer.py")
    EntryPointDetector = _epd.EntryPointDetector
    blackout_warning = _epd.blackout_warning
    library_seed_ids = _epd.library_seed_ids
    real_entry_point_ids = _epd.real_entry_point_ids
    ReachabilityAnalyzer = _ra.ReachabilityAnalyzer

    call_graph_path = os.path.join(output_dir, "call_graph.json")

    if not os.path.exists(call_graph_path):
        print(
            "  [Warning] call_graph.json not found — skipping reachability filter",
            file=sys.stderr,
        )
        return dataset

    print(f"\n[Reachability Filter] Filtering to {processing_level} units...", file=sys.stderr)

    call_graph_data = read_json(call_graph_path)
    functions = call_graph_data.get("functions", {})
    call_graph = call_graph_data.get("call_graph", {})
    reverse_call_graph = call_graph_data.get("reverse_call_graph", {})

    # Detect entry points structurally, then seed with any extras (e.g. LLM-promoted).
    detector = EntryPointDetector(functions, call_graph)
    entry_points = detector.detect_entry_points()
    # #722 / r3-F1: the DETECTOR-ONLY seed set, before any library union — the
    # smallest seed set this filter can run with; its guard retention is
    # unioned into every library-mode run so that adding seeds (library
    # seeds or LLM extras) can never shrink the kept set.
    _detector_only_eps = set(entry_points)
    # #602: the STRUCTURAL baseline (detector + library seeds, WITHOUT the
    # LLM-promoted extras) is a SIDE COMPUTATION on a copy, inserted before
    # the union — the union below is unchanged, and the seed unions are set
    # operations ((D ∪ X) ∪ B = (D ∪ B) ∪ X; the BFS closure is
    # seed-order-independent), so the main filter's inputs and outputs are
    # identical for every pre-existing shape. The side computation gives
    # the counterfactual: what the structural pass alone retains.
    # The baseline counts DATASET units (not graph ids — the analyzer's
    # reachable set can include ids absent from the dataset).
    _baseline_seed = set(entry_points)
    if library_mode:
        _baseline_seed |= library_seed_ids(functions)
    _baseline_ids = None
    _baseline_unmeasurable = None
    if extra_entry_points:
        if real_entry_point_ids(_baseline_seed, functions):
            _baseline_analyzer = ReachabilityAnalyzer(
                functions=functions,
                reverse_call_graph=reverse_call_graph,
                entry_points=_baseline_seed,
            )
            _baseline_ids = _baseline_analyzer.get_all_reachable()
        else:
            # #602: the decomposition's most-informative case — the LLM
            # extras are the ONLY real seeds; synthetic-harness seeds are
            # not real entry points, so there is no structural baseline to
            # measure against (the structural-only run would have kept ALL
            # units — the extras can only narrow, and by an unmeasurable
            # amount). Disclosed, never silently absent.
            _baseline_unmeasurable = "no_real_structural_seeds"
    if extra_entry_points:
        entry_points = entry_points | extra_entry_points
    # #722 / r4-F3: the extras WITHOUT the library seeds — the third seed
    # subset whose retention rides along when both are present, so turning
    # library mode on can never shrink the kept set of an extras run either.
    _extras_without_library_eps = set(entry_points)
    # Library-mode (opt-in): the public API is the entry surface. Union-only —
    # never demotes a structurally-detected app entry point, so an app scan with
    # the flag on can only gain reachable units, never lose one.
    if library_mode:
        entry_points = entry_points | library_seed_ids(functions)

    units = dataset.get("units", [])
    original_count = len(units)

    # #722 / r3-F1: the guard must be MONOTONE in seeds against the FIXED
    # seed-subset baselines (r9-N1 / r10-N1 name the exact claim): a run
    # whose seeds are a SUPERSET of a MEASURED baseline (the structural
    # baseline — detector + library seeds, without the LLM extras — when a
    # real structural frontier exists; the detector-only closure under
    # library mode; the extras without the library seeds when both are
    # present) never keeps fewer units than that baseline. The extras shrink
    # the candidate set and move the rate, so the combined guard alone could
    # go silent and prune the roots the baseline's run had kept. (When every
    # structural seed is synthetic the structural-only run is the keep-all
    # pass-through and the extras can only narrow — #602, the
    # no_real_structural_seeds case; and between two arbitrary extras sets the
    # kept set is not monotone; production runs one extras set per scan.) The
    # retention joins the kept set below and the #602 baseline (r3-F2: a unit
    # the structural pass keeps through the guard is never an LLM gain).
    _unit_ids = {u.get("id", "") for u in units}
    # the seed-subset baselines whose guard retention rides along: the
    # structural baseline (detector + library seeds, when LLM extras are
    # present — the #602 counterfactual, which is the structural pass AS IT
    # RUNS, guard included) and the detector-only closure (library mode)
    _baseline_retentions = {}
    if _baseline_ids is not None:
        _r, _g = orphan_root_retention(
            _unit_ids - _baseline_ids, call_graph, reverse_call_graph,
            reachable_ids=_baseline_ids)
        _baseline_retentions["structural"] = (_r, _g)
        _baseline_ids = set(_baseline_ids) | _r
    if library_mode and real_entry_point_ids(_detector_only_eps, functions):
        _detector_ids = ReachabilityAnalyzer(
            functions=functions, reverse_call_graph=reverse_call_graph,
            entry_points=_detector_only_eps).get_all_reachable()
        _r, _g = orphan_root_retention(
            _unit_ids - _detector_ids, call_graph, reverse_call_graph,
            reachable_ids=_detector_ids)
        _baseline_retentions["detector_only"] = (_r, _g)
        # the library-mode run WITHOUT extras keeps this retention too, so
        # it belongs to the structural pass's kept set (r4-F1)
        if _baseline_ids is not None:
            _baseline_ids = set(_baseline_ids) | _r
    if library_mode and extra_entry_points and real_entry_point_ids(_extras_without_library_eps, functions):
        _x_ids = ReachabilityAnalyzer(
            functions=functions, reverse_call_graph=reverse_call_graph,
            entry_points=_extras_without_library_eps).get_all_reachable()
        _r, _g = orphan_root_retention(
            _unit_ids - _x_ids, call_graph, reverse_call_graph, reachable_ids=_x_ids)
        _baseline_retentions["extras_without_library"] = (_r, _g)

    # Empty-seed safety-net: a zero entry-point seed would prune EVERY unit
    # (the BFS frontier starts empty), silently emptying the dataset and
    # reporting a 100% reduction as success. That is the dominant failure mode
    # for non-web library / stdlib targets, whose ordinary functions are not a
    # seedable entry type. Rather than a silent total blackout, degrade to
    # pass-through (keep all units, unfiltered) and record a loud warning so the
    # degraded result is never silent. Higher-level callers may still seed
    # ``extra_entry_points`` to get real filtering.
    real_eps = real_entry_point_ids(entry_points, functions)
    if not real_eps and original_count > 0:
        why = ("Only synthetic fuzz-harness entry points detected"
               if entry_points else "No entry points detected")
        warning = (
            f"{why} — reachability cannot seed a real frontier. "
            "Returning all units unfiltered to avoid a silent blackout; "
            f"'{processing_level}' filtering was NOT applied. "
            "Use --library-mode to seed the exported public API surface."
        )
        print(f"  [Warning] {warning}", file=sys.stderr)
        _rec = {
            "original_units": original_count,
            "entry_points": len(entry_points),
            "reachable_units": original_count,
            "filtered_out": 0,
            "reduction_percentage": 0,
            "warning": warning,
            # #738: WHICH seeding mode this filter ran with — the artifact
            # must explain a coverage delta between two scans of the same
            # repo (the classification lottery can flip the derived mode
            # across runs; the operator diffing datasets needs the mode in
            # the metadata, not only in a step report).
            "library_mode": bool(library_mode),
        }
        # #520: the seed-class counts on BOTH branches — the keep-all record
        # must not read as "no signal" when synthetic-only seeding was the cause.
        _rec["structural_entry_points"], _rec["incidental_entry_points"] = (
            _epd.classify_seeds(detector.entry_point_details))
        # #602: the decomposition's most-informative case lands HERE — the
        # LLM extras were the only seeds and the structural baseline could
        # not run. The marker (never silent absence — absence reads as
        # "no LLM extras").
        if _baseline_unmeasurable is not None:
            _rec["reachability_baseline"] = _baseline_unmeasurable
        # #328 (wave r1, opus+fable): the effective level on the pass-through
        # path is "all" — nothing was pruned — and this is the case where
        # recording it matters MOST: without it the record looks identical to
        # "no fallback happened". The request is recorded beside it; the
        # blackout warning prose already carries the "NOT applied" message, so
        # no redundant level_fallback_warning key rides this branch.
        _rec["effective_processing_level"] = "all"
        if processing_level in ("codeql", "exploitable"):
            _rec["requested_processing_level"] = processing_level
        dataset.setdefault("metadata", {})["reachability_filter"] = _rec
        return dataset

    # Compute reachable set (BFS forward from entry points)
    reachability = ReachabilityAnalyzer(
        functions=functions,
        reverse_call_graph=reverse_call_graph,
        entry_points=entry_points,
    )
    reachable_ids = reachability.get_all_reachable()

    # #722: the orphan-rate guard — the #301 advisory's fire condition as a
    # decision input. A would-be-pruned set that is mostly orphans (no
    # non-self caller) is a call graph missing its edges, not proof of
    # unreachability: every orphan root and its forward closure is RETAINED
    # instead of pruned. Below the floor or at/below the rate the kept set is
    # byte-identical to before. The decision is recorded on its own key.
    _pre_guard_reachable = set(reachable_ids)
    _run_candidates = _unit_ids - _pre_guard_reachable
    _guard_retain, _orphan_guard = orphan_root_retention(
        _run_candidates,
        call_graph, reverse_call_graph, reachable_ids=reachable_ids)
    if _orphan_guard is not None:
        reachable_ids = reachable_ids | _guard_retain
    # the baselines' retentions ride along (monotonicity in seeds): a seed
    # superset never keeps fewer units than the run it was derived from
    _baseline_retain = set()
    _fired_baselines = {name: g for name, (_r, g) in _baseline_retentions.items() if g is not None}
    for _r, _g in _baseline_retentions.values():
        _baseline_retain |= _r
    reachable_ids = reachable_ids | _baseline_retain
    if _orphan_guard is not None:
        if _fired_baselines:
            # r6-F1: the outcome keys describe the RUN (own ∪ baseline retention
            # over the run's candidates); the own pass's numbers stay labelled
            _orphan_guard = merge_guard_record(
                _orphan_guard, _run_candidates, _guard_retain, _baseline_retain,
                {name: g["retained_units"] for name, g in _fired_baselines.items()})
    elif _fired_baselines:
        # r5-F1: the run's own guard was silent — the record describes THIS
        # run (its own would-be prune, what rode along, what remains) and
        # carries the counterfactual pass's numbers under baseline_record
        _first = next(iter(_fired_baselines))
        # r7-F4 / r8-F1: the run's own pre-guard asymmetry class is counted
        # here too, so the graph bug stays loud on the borrowed path
        _orphan_guard = borrowed_guard_record(
            _run_candidates, _baseline_retain, _first, _fired_baselines[_first],
            pre_guard_reachable=_pre_guard_reachable, call_graph=call_graph)
        _orphan_guard["baseline_retained_units"] = {name: g["retained_units"] for name, g in _fired_baselines.items()}

    # Filter dataset units and stamp reachability tags
    filtered_units = []
    for u in units:
        unit_id = u.get("id", "")
        if unit_id in reachable_ids:
            u["reachable"] = True
            # r5-F3: the marker names the units the GUARD kept — not ones the
            # seeds already reached (a library seed is a root in a baseline)
            if (unit_id in _guard_retain or unit_id in _baseline_retain) and unit_id not in _pre_guard_reachable:
                u["orphan_guard_retained"] = True
            # Preserve any is_entry_point=True already set (e.g. by LLM stage).
            u["is_entry_point"] = (unit_id in entry_points) or u.get("is_entry_point", False)
            if unit_id in entry_points and not u.get("entry_point_reason"):
                u["entry_point_reason"] = detector.get_entry_point_reason(unit_id)
            filtered_units.append(u)

    dataset["units"] = filtered_units

    # Record filter metadata
    reduction_pct = (
        round((1 - len(filtered_units) / original_count) * 100, 1)
        if original_count > 0
        else 0
    )
    _structural_eps, _incidental_eps = _epd.classify_seeds(
        detector.entry_point_details)
    _filter_rec = {
        "original_units": original_count,
        "entry_points": len(entry_points),
        "structural_entry_points": _structural_eps,
        "incidental_entry_points": _incidental_eps,
        "reachable_units": len(filtered_units),
        "filtered_out": original_count - len(filtered_units),
        "reduction_percentage": reduction_pct,
        # #738: the seeding mode, same as the keep-all branch's record.
        "library_mode": bool(library_mode),
    }
    if _orphan_guard is not None:
        # #722: the decision on its own key, present-only (absence reads as
        # "the guard did not fire").
        _filter_rec["orphan_guard"] = _orphan_guard
    # #602: the decomposition — units_newly_reachable is derived from the
    # counterfactual baseline (the DATASET units the combined seeds retain
    # that the structural-only closure does NOT), making the promoted-vs-
    # retained relationship self-explaining. The key is ABSENT when the
    # baseline is unmeasurable (no LLM extras: nothing to decompose; the
    # keep-all path: retained units are NOT proven reachable — reporting
    # them as LLM gains would be a fabrication).
    if _baseline_ids is not None:
        _filter_rec["structural_reachable_units"] = sum(
            1 for u in units if u.get("id", "") in _baseline_ids)
        # #722: a guard-retained unit is the guard's doing, never an LLM gain
        # (r8-F2: such units are a third bucket outside the two #602 keys —
        # the guard record's retained_units names them).
        _filter_rec["units_newly_reachable"] = sum(
            1 for u in filtered_units
            if u.get("id", "") not in _baseline_ids
            and u.get("id", "") not in _guard_retain
            and u.get("id", "") not in _baseline_retain)   # r7-F2: any guard retention
    elif _baseline_unmeasurable is not None:
        # The synthetic-only case — the most-informative decomposition:
        # the LLM extras were the ONLY real seeds. The keys stay absent;
        # the marker explains WHY (never silent absence — absence alone
        # reads as "no LLM extras").
        _filter_rec["reachability_baseline"] = _baseline_unmeasurable
    dataset.setdefault("metadata", {})["reachability_filter"] = _filter_rec

    print(f"  Entry points detected: {len(entry_points)}", file=sys.stderr)
    print(
        f"  Units: {original_count} -> {len(filtered_units)} "
        f"({reduction_pct}% reduction)",
        file=sys.stderr,
    )

    # #520 (the fable+astra fold): the seed-quality advisory rides its OWN
    # key — following the orphan_advisory pattern — so it can never displace
    # the forward-asymmetry invariant from the reserved ``warning`` slot (the
    # correctness voice outranks the seed-quality voice at ANY reduction).
    # extra_seed_count = the ACCEPTED-EFFECTIVE caller-supplied seeds
    # (deduplicated, resolved to graph nodes) — named in the wording, never
    # classified.
    _extra_seeds_effective = sum(
        1 for s in (extra_entry_points or [])
        if s in reachable_ids or s in {u.get("id") for u in units}
    )
    _blackout = blackout_warning(
        detector.entry_point_details, original_count,
        len(filtered_units), library_mode=library_mode,
        extra_seed_count=_extra_seeds_effective)
    if _blackout:
        dataset["metadata"]["reachability_filter"]["blackout_advisory"] = _blackout
        print(f"  [Advisory] {_blackout}", file=sys.stderr)

    # Per-unit prune telemetry (ADDITIVE, all-language; advisory — must never crash
    # the filter). Merges classification keys + the pruned_units.json sidecar; a
    # forward-asymmetry warning is recorded only if a blackout warning did not
    # already claim the slot. call_graph/reverse_call_graph are the UN-pruned graphs.
    _rf = dataset["metadata"]["reachability_filter"]
    _pruned_ids = [u.get("id", "") for u in units if u.get("id", "") not in reachable_ids]
    # #741: original_count is the PARSED total — the denominator the orphan-rate
    # advisory needs to stay readable when the prune set is small (library mode).
    _extra, _asym_warning, _orphan_advisory = compute_prune_telemetry(
        reachable_ids, sorted(_pruned_ids), call_graph, reverse_call_graph, output_dir,
        total_parsed_units=original_count, orphan_guard=_orphan_guard)
    _rf.update(_extra)
    # #520 (the fable+astra fold): with the advisory on its own key, the
    # reserved ``warning`` slot belongs to the correctness signals — the
    # forward-asymmetry invariant lands whenever it fires, no longer crowded
    # out by the seed-quality advisory.
    if _asym_warning and "warning" not in _rf:
        _rf["warning"] = _asym_warning
        print(f"  [Warning] {_asym_warning}", file=sys.stderr)
    # #301: the orphan-rate advisory — its own key, NEVER the reserved
    # ``warning`` slot, and it reaches the scan summary on stderr.
    if _orphan_advisory:
        _rf["orphan_advisory"] = _orphan_advisory
        print(f"  [Advisory] {_orphan_advisory}", file=sys.stderr)

    # Record the level that actually ran, so the artifact answers "what
    # filtering was applied?" even when no fallback happened (#328).
    _rf["effective_processing_level"] = "reachable"

    # Warn about unimplemented higher-level filters (#328: the warning now
    # reaches the RESULT STRUCTURE the way the asymmetry warning above does,
    # in its OWN key — the reserved ``warning`` slot may already hold the
    # blackout text, and dropping the fallback note there would be the same
    # silent drop this fixes — and the request is recorded beside it. The
    # fallback itself is fail-safe (the unapplied filters are narrowing:
    # more units analysed than the label implies, none dropped); the defect
    # being fixed is the artifact silently claiming the requested level.)
    if processing_level in ("codeql", "exploitable"):
        if processing_level == "codeql":
            _fb = ("CodeQL filter not yet wired into the core reachability "
                   "filter path. Returning reachable units only.")
        else:
            _fb = ("Exploitable filter (CodeQL + LLM classification) not yet "
                   "wired into the core reachability filter path. Returning "
                   "reachable units only.")
        _rf["level_fallback_warning"] = _fb
        _rf["requested_processing_level"] = processing_level
        print(f"  [Warning] {_fb}", file=sys.stderr)

    return dataset


# Private alias kept for the Python parser path which calls it directly.
_apply_reachability_filter = apply_reachability_filter


# ---------------------------------------------------------------------------
# Python parser
# ---------------------------------------------------------------------------

def _parse_python(repo_path: str, output_dir: str, processing_level: str, skip_tests: bool = True, name: str = None, library_mode: bool = False) -> ParseResult:
    """Invoke the Python parser.

    The Python parser has a clean `parse_repository()` function that we can
    call directly (it's the best-structured of the three).
    """
    if _verbose_parser_output():
        print("[Parser] Running Python parser...", file=sys.stderr)

    # Import and call directly — the Python parser is well-structured
    parser_dir = str(_CORE_ROOT / "parsers" / "python")
    if parser_dir not in sys.path:
        sys.path.insert(0, parser_dir)

    from parsers.python.parse_repository import parse_repository as _py_parse

    dataset_path = os.path.join(output_dir, "dataset.json")
    analyzer_output_path = os.path.join(output_dir, "analyzer_output.json")

    options = {
        "dataset_name": name or Path(repo_path).name,
        "output_dir": output_dir,  # For intermediate files
        "skip_tests": skip_tests,
        # Presentation-only passthrough -- see suppress_summary_announcement()
        # above. Never read for anything other than parse_repository.py's
        # own compact "Repository analyzed" summary line.
        "suppress_summary": _summary_announcement_suppressed(),
    }

    dataset, analyzer_output = _py_parse(repo_path, options)

    # Apply reachability filter if processing_level requires it
    if processing_level != "all":
        dataset = _apply_reachability_filter(dataset, output_dir, processing_level,
                                             library_mode=library_mode)

    # Write outputs
    write_json(dataset_path, dataset)
    write_json(analyzer_output_path, analyzer_output)
    units_count = len(dataset.get("units", []))
    if _verbose_parser_output():
        print(f"  Python parser complete: {units_count} units", file=sys.stderr)

    return ParseResult(
        dataset_path=dataset_path,
        analyzer_output_path=analyzer_output_path,
        units_count=units_count,
        language="python",
        processing_level=processing_level,
    )


# ---------------------------------------------------------------------------
# JavaScript/TypeScript parser
# ---------------------------------------------------------------------------

def _lock_dependency_pins(lock_path: Path) -> dict[str, tuple[str | None, str | None]]:
    """Map ``node_modules/...`` path -> ``(version, integrity)`` from a lockfile.

    Reads both npm lockfile flavours with the same code: the committed
    ``package-lock.json`` and the ``node_modules/.package-lock.json`` npm
    leaves behind in an installed tree.

    Three kinds of entry are EXCLUDED, because the two files legitimately
    disagree about them and comparing them would report a correct tree as
    stale -- which would re-run ``npm ci`` on every single parse:

    * the root ``""`` entry -- it describes this project rather than a
      dependency, and only the committed file carries it;
    * ``optional`` entries -- the lockfile enumerates every platform's
      prebuilt native binary, and a machine installs only the one matching
      it (here: one of the ``@typescript/typescript-*`` set);
    * ``dev`` entries -- a production install omits devDependencies.

    Integrity is compared alongside the version: a republished tarball keeps
    the version string and changes the hash.

    Raises:
        ValueError: the file is not a lockfile shape (including torn JSON).
        OSError: the file could not be read.
    """
    data = read_json(lock_path)
    if not isinstance(data, dict):
        raise ValueError(f"{lock_path}: lockfile is not a JSON object")
    packages = data.get("packages")
    if not isinstance(packages, dict):
        raise ValueError(f"{lock_path}: lockfile has no 'packages' object")

    pins: dict[str, tuple[str | None, str | None]] = {}
    for name, meta in packages.items():
        if not name:
            continue  # the root entry
        if not isinstance(meta, dict):
            raise ValueError(f"{lock_path}: lockfile entry {name!r} is not an object")
        if meta.get("optional") or meta.get("dev"):
            continue
        pins[name] = (meta.get("version"), meta.get("integrity"))
    return pins


def _js_deps_installed() -> bool:
    """Return True only if a *complete and current* npm ci install is in place.

    Checking that ``node_modules/`` exists is not enough: a prior install that
    was killed (Ctrl+C, OOM, disk full) leaves a partial directory. npm writes
    ``node_modules/.package-lock.json`` at the *end* of a successful install,
    so we use that as the completion sentinel.

    The sentinel's EXISTENCE is not enough either: it records that an install
    finished, not that it installed what ``package-lock.json`` now pins. On
    its own it made a lockfile bump -- a transitive security upgrade, say --
    a no-op for every checkout that had already bootstrapped once: the
    sentinel was still there, so the bootstrap skipped and the outdated tree
    was reused indefinitely. So the sentinel is also COMPARED against the
    committed lockfile, and a mismatch re-runs the install.
    """
    marker = _JS_PARSER_DIR / "node_modules" / ".package-lock.json"
    if not marker.is_file():
        return False

    committed_lock = _JS_PARSER_DIR / "package-lock.json"
    if not committed_lock.is_file():
        # Nothing to be stale relative to: keep the completion sentinel as
        # the sole signal, exactly as before.
        return True

    try:
        installed = _lock_dependency_pins(marker)
        required = _lock_dependency_pins(committed_lock)
    except (OSError, ValueError):
        # A torn or unreadable lockfile is NOT an error to raise from here.
        # npm rewrites the marker in place, so a concurrent bootstrap can be
        # observed mid-write, and both call sites below run this check --
        # including the fast path outside the lock. Report "not installed"
        # and let the caller re-bootstrap under the lock.
        return False

    # SYMMETRIC equality, not "is everything the lock requires present?". An
    # EXTRA installed package is a dependency the lockfile no longer pins (a
    # removed or downgraded transitive) and it stays importable on disk until
    # the install is redone, so it has to read as stale too.
    return installed == required


# #325: the npm ci bootstrap bound — the parse-step convention (PR
# #135's timeout=1800). Module-level so a test can inject a small bound and
# EXECUTE the diagnosis path instead of grepping the source for it.
_NPM_INSTALL_TIMEOUT_S = 1800


def _ensure_js_parser_dependencies() -> None:
    """Install the JS parser's Node dependencies on first use.

    Mirrors the Go CLI's venv bootstrap (apps/openant-cli/internal/python/runtime.go):
    the first invocation installs, subsequent invocations are a no-op. Runs only
    when a JS repo is actually being parsed, so Python/Go-only users never need npm.

    Concurrency: uses a lockfile so two parallel parses don't both run
    ``npm ci`` in the same directory (which can corrupt node_modules).
    """
    if _js_deps_installed():
        return

    if not (_JS_PARSER_DIR / "package.json").is_file():
        raise RuntimeError(
            f"JS parser package.json not found at {_JS_PARSER_DIR / 'package.json'}. "
            "The openant-core install may be incomplete."
        )

    npm = shutil.which("npm")
    if npm is None:
        raise RuntimeError(
            "JavaScript parser dependencies are not installed and `npm` is not on PATH. "
            f"Install Node.js/npm, then run: npm ci (from {_JS_PARSER_DIR})"
        )

    # Serialize concurrent bootstraps. The lockfile lives next to package.json so
    # it's always on the same filesystem as the install target.
    lock_path = _JS_PARSER_DIR / ".openant-npm-install.lock"
    # the wait budget outlasts a legitimate install (the bounded npm ci
    # inside the lock holds it for up to 30 minutes): the install bound + 5
    # minutes of slack.
    with _file_lock(lock_path, what="the npm ci bootstrap",
                    wait_seconds=1800 + 300):
        # Re-check under the lock: another process may have finished while we waited.
        if _js_deps_installed():
            return

        print(
            "[Parser] Installing JS parser dependencies (first run, this may take a minute)...",
            file=sys.stderr,
        )
        # #325: PR #135 bounded the parse subprocesses and named this call
        # as a deferred follow-up ("a separate unbounded subprocess... a
        # tracked follow-up, out of scope here") — the follow-up. A stalled
        # npm (a blocking postinstall script, a registry stall outlasting
        # npm's own retry budget) hung its process indefinitely AND every
        # concurrent parse behind the lock it holds. The parse steps use
        # timeout=1800; the bootstrap gets the same convention.
        # Wave r1 (three axes): the named diagnosis is IMPLEMENTED, not
        # asserted — and the timeout kills npm's whole PROCESS GROUP: a
        # killed npm leaves its postinstall grandchild writing node_modules
        # while the lock releases and the next waiter starts a CONCURRENT
        # install into the same tree — exactly the corruption the lock
        # exists to prevent. start_new_session puts npm in its own group
        # so the kill can reach the grandchildren.
        _npm_proc = subprocess.Popen(
            [npm, "ci"],
            cwd=str(_JS_PARSER_DIR),
            stdout=sys.stderr,
            stderr=sys.stderr,
            start_new_session=(os.name != "nt"),
        )
        try:
            _rc = _npm_proc.wait(timeout=_NPM_INSTALL_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            if os.name != "nt":
                try:
                    os.killpg(os.getpgid(_npm_proc.pid), 9)
                except (ProcessLookupError, PermissionError, OSError):
                    pass
            _npm_proc.kill()
            _npm_proc.wait()
            raise RuntimeError(
                f"`npm ci` (from {_JS_PARSER_DIR}) exceeded the "
                f"{_NPM_INSTALL_TIMEOUT_S}s install bound and was killed "
                "with its process group. Re-run the command; if it persists, "
                "inspect the npm output above for the stalled postinstall step."
            ) from None
        if _rc != 0:
            raise RuntimeError(
                f"`npm ci` failed in {_JS_PARSER_DIR} with exit code "
                f"{_rc}. See npm output above for details; you can "
                f"reproduce with: npm ci (from {_JS_PARSER_DIR}). An "
                "'in sync' EUSAGE error means the committed lock is out "
                "of sync with package.json -- a maintainer regenerates "
                "the lock in a PR; do not run `npm install` here (it "
                "rewrites the tracked lock, #795)."
            )


@contextlib.contextmanager
def _file_lock(lock_path: Path, *, what: str, wait_seconds: float):
    """Cross-platform exclusive file lock as a context manager.

    Uses ``msvcrt`` on Windows and ``fcntl`` elsewhere. Acquires within
    ``wait_seconds`` and releases on exit. The lockfile itself is left in
    place; only the OS-level lock matters for mutual exclusion.

    #325 (wave r1, three axes): BOTH platforms take the SAME bounded,
    # retry-loop wait — the deadline and the caller's ``what`` are
    # parameters, not baked into this helper (a generic lock must not
    # carry npm's timeout and message). The POS POSIX branch catches ONLY
    # BlockingIOError (contention — EAGAIN/EWOULDBLOCK): every other errno
    # is a hard failure (ENOLCK, EINVAL, EOPNOTSUPP on some container
    # volume mounts) and re-raises immediately — a blanket ``except
    # OSError`` turned a fast, accurately-classified os_error into a
    # 35-minute spin with a false "wedged" diagnosis. The timeout message
    # states the OBSERVED FACT (lock not acquired within the budget) — it
    # cannot know WHY (a legitimate fresh install can hold the section
    # for its own full bound; N waiters can chain N generations).
    """
    import time

    lock_path.parent.mkdir(parents=True, exist_ok=True)
    # "w" (not "a+") so the file pointer is at byte 0 — msvcrt.locking locks a
    # range starting at the *current* file position, so different positions
    # would mean non-overlapping (i.e. non-exclusive) locks.
    f = open_utf8(lock_path, "w")
    deadline = time.monotonic() + wait_seconds
    try:
        if os.name == "nt":
            import msvcrt

            while True:
                try:
                    f.seek(0)
                    msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise RuntimeError(
                            f"{what}: the lock at {lock_path} was not "
                            f"acquired within {wait_seconds:.0f}s — another "
                            "process holds it (a first-run install can hold "
                            "it for its own full bound)."
                        ) from None
                    time.sleep(1.0)
            try:
                yield
            finally:
                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            while True:
                try:
                    fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise RuntimeError(
                            f"{what}: the lock at {lock_path} was not "
                            f"acquired within {wait_seconds:.0f}s — another "
                            "process holds it (a first-run install can hold "
                            "it for its own full bound)."
                        ) from None
                    time.sleep(1.0)
            try:
                yield
            finally:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)
    finally:
        f.close()


def _parse_via_subprocess(
    language: str,
    repo_path: str,
    output_dir: str,
    processing_level: str,
    skip_tests: bool = True,
    name: str = None,
    library_mode: bool = False,
) -> ParseResult:
    """Invoke a language's parser as a subprocess.

    Every non-Python parser shares one argv contract::

        <script> <repo_path> --output <dir> --processing-level <level>
                 [--name N] [--skip-tests] [--library-mode]

    and writes the same artifact set into *output_dir*. This used to be six
    near-identical function bodies (javascript, go, c, ruby, php, zig) that
    differed only in a log string, a script path, a language literal, and — for
    JavaScript alone — an npm bootstrap. Collapsing them means adding a
    language is a `config/languages.json` edit plus a `parsers/<lang>/`
    directory, rather than another copy of this function.

    The script path and the bootstrap hook both come from the registry, so the
    dispatch table and the detection table can no longer disagree.

    Args:
        language: Registry language name.
        repo_path: Absolute path to the repository to parse.
        output_dir: Directory to write dataset.json / analyzer_output.json into.
        processing_level: "all", "reachable", "codeql" or "exploitable".
        skip_tests: Exclude test files from parsing.
        name: Dataset name override.
        library_mode: Seed the public API surface as reachability entry points.

    Returns:
        ParseResult for this language.

    Raises:
        RuntimeError: If the parser subprocess exits non-zero.
        ValueError: If the language has no registered subprocess parser.
    """
    spec = load_registry().get(language)
    if spec is None or spec.parser_mode != "subprocess":
        raise ValueError(f"No subprocess parser registered for language: {language}")

    # Per-language pre-hook. Only JavaScript has one: its parser carries its
    # own package.json and needs node_modules present before it can run.
    if spec.bootstrap == "npm":
        _ensure_js_parser_dependencies()

    if _verbose_parser_output():
        print(f"[Parser] Running {language} parser...", file=sys.stderr)

    parser_script = parser_script_path(language)
    if parser_script is None:
        # #273: the guard rejected the config's parser.script (absolute
        # path, .. escape, or symlink escape out of the engine root) or the
        # language has no script. Say THAT — a bare str(None) spawn would
        # fail with a misleading generic RuntimeError exactly in the
        # hostile-config scenario this guard exists for.
        raise RuntimeError(
            f"No runnable parser script for language {language!r}: the "
            "registry entry has no parser.script, or its value was "
            "rejected by the engine-root containment guard "
            "(config/languages.json may come from an untrusted source — "
            "see parser_script_path)"
        )

    cmd = [
        sys.executable, str(parser_script),
        repo_path,
        "--output", output_dir,
        "--processing-level", processing_level,
    ]

    if name:
        cmd.extend(["--name", name])
    if skip_tests:
        cmd.append("--skip-tests")
    if library_mode:
        cmd.append("--library-mode")

    # Under AUTOPATCHER_PARSER_QUIET (Auto Patcher's default/quiet modes
    # only), the child's stdout -- its full "PARSER PIPELINE TEST" progress
    # report -- goes to a temporary file instead of the terminal and is
    # replayed only if the parser fails. A file, not a pipe: a grandchild
    # that inherits the descriptor can never block us on a pipe. The
    # child's stderr is untouched. Unset (every other command), output is
    # exactly as before.
    with (contextlib.nullcontext(None) if _verbose_parser_output()
          else tempfile.TemporaryFile(mode="w+", encoding="utf-8", errors="replace")) as quiet_stdout:

        def _replay_quiet_stdout() -> None:
            if quiet_stdout is not None:
                quiet_stdout.seek(0)
                sys.stderr.write(quiet_stdout.read())

        try:
            result = subprocess.run(
                cmd,
                stdout=quiet_stdout if quiet_stdout is not None else sys.stderr,
                stderr=sys.stderr,
                cwd=str(_CORE_ROOT),
                timeout=1800,  # 30 min — large repos, tree-sitter/Node/Go toolchains
                # #303: the child resolves THIS checkout by construction — the shared
                # venv's editable .pth (re-pointable mid-scan by a concurrent session)
                # cannot win over an explicit PYTHONPATH entry.
                env=child_interpreter_env(),
            )
        except Exception:  # timeout, OSError, ...: replay, then propagate unchanged
            _replay_quiet_stdout()
            raise
        if result.returncode != 0:
            _replay_quiet_stdout()

    if result.returncode != 0:
        raise RuntimeError(f"{language} parser failed with exit code {result.returncode}")

    dataset_path = os.path.join(output_dir, "dataset.json")
    analyzer_output_path = os.path.join(output_dir, "analyzer_output.json")

    # Count units
    units_count = 0
    if os.path.exists(dataset_path):
        data = read_json(dataset_path)
        units_count = len(data.get("units", []))

    if _verbose_parser_output():
        print(f"  {language} parser complete: {units_count} units", file=sys.stderr)

    return ParseResult(
        dataset_path=dataset_path,
        analyzer_output_path=analyzer_output_path if os.path.exists(analyzer_output_path) else None,
        units_count=units_count,
        language=language,
        processing_level=processing_level,
    )


# Named aliases, preserved so any test or downstream import that references a
# parser by its original symbol keeps working.
_parse_javascript = functools.partial(_parse_via_subprocess, "javascript")
_parse_go = functools.partial(_parse_via_subprocess, "go")
_parse_c = functools.partial(_parse_via_subprocess, "c")
_parse_ruby = functools.partial(_parse_via_subprocess, "ruby")
_parse_php = functools.partial(_parse_via_subprocess, "php")
_parse_zig = functools.partial(_parse_via_subprocess, "zig")

ParserFn = Callable[..., ParseResult]


def _parser_for(language: str) -> ParserFn:
    """Resolve the parser callable for a language.

    Resolution order matters:

    1. A module-level ``_parse_<language>`` attribute, looked up DYNAMICALLY.
       This is what preserves the long-standing monkeypatch seam — tests swap
       ``parser_adapter._parse_python`` to stub out parsing (see
       tests/test_parse_fresh.py). Capturing the function object once at import
       time would silently ignore those patches, turning a stubbed test into a
       real parse.
    2. Otherwise, build the subprocess parser straight from the registry, so a
       language added to ``config/languages.json`` works without also needing a
       hand-written alias here.

    Raises:
        KeyError: If the language is not in the registry.
        ValueError: If the registry marks it in-process but no implementation
            is bound — a config error, not a user error.
    """
    spec = load_registry()[language]

    override = globals().get(f"_parse_{language}")
    if override is not None:
        return override

    if spec.parser_mode == "inprocess":
        raise ValueError(
            f"Language {language!r} is registered as in-process but has no "
            f"_parse_{language} implementation."
        )
    return functools.partial(_parse_via_subprocess, language)
