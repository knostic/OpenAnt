#!/usr/bin/env python3
"""
OpenAnt CLI — Unified command-line interface for vulnerability analysis.

Commands:
    openant scan /path/to/repo --output /tmp/results
    openant parse /path/to/repo --output /tmp/results
    openant generate-context /path/to/repo -o /tmp/results/application_context.json
    openant enhance dataset.json --analyzer-output ao.json --repo-path /repo -o enhanced.json
    openant analyze dataset.json --output /tmp/results
    openant verify results.json --analyzer-output ao.json --output /tmp/results
    openant build-output results.json -o pipeline_output.json
    openant dynamic-test pipeline_output.json -o /tmp/dt/
    openant report results.json --format html --output report.html

All commands output JSON to stdout and logs to stderr.
Exit codes: 0 = clean, 1 = vulnerabilities found, 2 = error.
"""

import argparse
import json
import os
import sys
import tempfile
from collections.abc import Iterable

from core.language_registry import supported_languages
from core.language_selection import (
    DEFAULT_MIN_FILES,
    DEFAULT_MIN_SHARE,
    report_exclusions,
    select_languages,
)
from core.verdict_taxonomy import FINDING_VERDICT_ORDER, fold_legacy_finding
from utilities.file_io import normalize_results, read_json


def _reachability_envelope_block(pipeline_output: dict) -> dict | None:
    """#323: build the reachability block for the scan exit envelope.

    The blackout advisory reaches ``pipeline_stats.reachability_warnings``
    (pipeline_output.json) but previously no CI-visible surface — the
    envelope carried nothing, so a blacked-out scan read as a clean small
    run. The block rides whenever a filter was applied OR a warning was
    recorded (wave r1, three axes): the NO-RECORD warning class
    ("filtering was requested but no reachability_filter record was found;
    reachable_units falls back to total_units and may overstate
    reachability") fires exactly when ``reachability_filter_applied`` is
    False — gating on the flag alone would silence the warning that
    overstates coverage, the exact class this fix closes.
    """
    stats = pipeline_output.get("pipeline_stats")
    if not isinstance(stats, dict):
        return None
    warnings = stats.get("reachability_warnings")
    if not isinstance(warnings, list):
        warnings = []
    warnings = [str(w) for w in warnings if isinstance(w, str) and w.strip()]
    if not stats.get("reachability_filter_applied") and not warnings:
        return None
    block = {
        "reachable_units": stats.get("reachable_units"),
        "original_units": stats.get("original_units"),
    }
    if warnings:
        block["reachability_warnings"] = warnings
    pct = stats.get("reachability_reduction_percentage")
    if isinstance(pct, (int, float)):
        block["reachability_reduction_percentage"] = pct
    return block


def _output_json(data: dict):
    """Write JSON to stdout."""
    json.dump(data, sys.stdout, indent=2)
    sys.stdout.write("\n")


def _positive_int(value: str) -> int:
    """argparse `type=` validator for --max-context-budget-windows -- a
    positive integer only, no unbounded sentinel (e.g. 0/-1/"unlimited")
    accepted."""
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(f"must be a positive integer, got {value!r}")
    if parsed < 1:
        raise argparse.ArgumentTypeError(f"must be a positive integer, got {value!r}")
    return parsed


from core.verdict_taxonomy import (SEVERITIES as _SEVERITY_ORDER, SEVERITY_FINDING_VERDICTS,
                                   severity_display_verdict)


def _severity_for_result(result: dict, displayed_verdict: str = None) -> str:
    """#215: the severity for one report-data finding — FINDING-ONLY (empty
    for non-findings: no badge, no SARIF severity), computed from the
    DISPLAYED verdict (wave round-2: the "Max iterations reached" downgrade
    must not leave a CRITICAL badge on an inconclusive row). A model value
    keeps; corrected/derived re-derive from that verdict."""
    verdict = (displayed_verdict if displayed_verdict is not None
               else severity_display_verdict(result))
    verdict = verdict.strip().lower()
    if verdict not in SEVERITY_FINDING_VERDICTS:
        return ""
    sev = result.get("severity")
    src = result.get("severity_source")
    if sev in _SEVERITY_ORDER and src == "model":
        return sev
    return "high" if verdict == "vulnerable" else "medium"


def _severity_source_for_result(result: dict, displayed_verdict: str = None) -> str:
    """The provenance matching _severity_for_result (empty when no severity)."""
    if _severity_for_result(result, displayed_verdict) == "":
        return ""
    sev = result.get("severity")
    src = result.get("severity_source")
    if sev in _SEVERITY_ORDER and src == "model":
        return "model"
    return src if src in ("corrected", "derived") else "derived"


def _deferred_edges(unit: dict) -> list:
    """#745: the unit's dataset call edges, BOTH directions, as id strings.

    The delegation-dismissed SAFE row's concern went elsewhere — and the
    corpus's delegations go UP ("the actual open-redirect risk exists at the
    callers": the row's direct_callers) and DOWN ("the dangerous operation
    lives in a helper this unit calls": direct_calls). Both edge sets are the
    followable ones (the same ids the result rows key on), so the row carries
    the union, deduped, order-stable.

    The #305 convention ("never a crash"): a malformed dataset entry —
    metadata not a dict, direct_calls/direct_callers not a list — reads as no
    edge, never a TypeError and never a char-split of a string value (the
    dataset is parser-produced, but the read is guarded like every other
    boundary the row build performs).
    """
    meta = unit.get("metadata") if isinstance(unit, dict) else None
    if not isinstance(meta, dict):
        return []
    out: list = []
    for key in ("direct_calls", "direct_callers"):
        vals = meta.get(key)
        if isinstance(vals, list):
            # only STRING ids (what the parsers emit): a malformed element
            # (None, a bool, a dict) is dropped, never str()-cast into a
            # phantom id that renders as an edge.
            out.extend(c for c in vals if isinstance(c, str))
    return list(dict.fromkeys(out))


def _unit_start_line(unit: dict) -> int:
    """#305 (the adjacent finding in the issue comment): the parsers emit
    ``start_line`` inside ``code.primary_origin`` and it survives
    enhancement — the report boundary dropped it, so the SARIF region had
    nothing to anchor to. Every malformed/hostile shape resolves to 0
    (unknown → file-scoped region), never a crash."""
    origin = unit.get("code") or {}
    if not isinstance(origin, dict):
        return 0
    origin = origin.get("primary_origin") or {}
    if not isinstance(origin, dict):
        return 0
    start_line = origin.get("start_line") or 0
    if not isinstance(start_line, int) or isinstance(start_line, bool):
        return 0
    return start_line


def _excluded_languages_for_report(summary: dict) -> list[str]:
    """#305 (wave catch BLOCKER 1+2): the scan summary's excluded_languages
    is a {lang: reason} DICT everywhere in Python — the Go consumer
    unmarshals []string, so an unconverted dict would break the JSON
    unmarshal outright. Format it as a list; and an operator --languages
    opt-out ("not requested via --languages") is a legitimate scoping
    choice, NOT a degradation — only involuntary exclusions reach the
    report/SARIF."""
    excl = (summary or {}).get("excluded_languages") or {}
    if isinstance(excl, dict):
        return sorted(
            f"{lang} ({reason})" for lang, reason in excl.items()
            if "not requested" not in str(reason))
    if isinstance(excl, list):
        return [str(x) for x in excl]
    return []


def _step_report_rows(step_reports: list[dict],
                      skip_reasons: dict | None = None) -> list[dict]:
    """Project step reports into the Go consumer's row shape (#305).

    The five display fields plus the degradation data the SARIF
    invocations block needs: per-step ``error_count`` (the #285 flat key,
    falling back to the raw errors list length) and the ``errors``
    themselves (capped — a pathological step must not balloon the report
    payload), and each step's disambiguated skip reason from the scan
    aggregate's ``steps_skipped_reasons``.

    #700: the diagnostic channel rides alongside — the #216/#605
    incompleteness markers (``cost_incomplete`` + the unpriced-model
    attribution) from the step report's ``token_usage``, and the
    discovery/skip counters from the summary: the #600 discovery block's
    per-language excluded-dirs counts (``excluded_directories`` — never a
    cross-language total; the flat count measures prune observations), the
    #602/#798 ``signals_skipped_unknown_unit`` and
    ``units_newly_reachable``. Every key is PRESENT-ONLY — a clean step's
    row keeps exactly the pre-#700 eight keys (byte-identical clean
    artifacts), and a hostile summary never fabricates a counter (a bool
    is not a count; a non-int never lands).
    """
    skip_reasons = skip_reasons or {}
    rows = []
    for sr in step_reports:
        duration = sr.get("duration_seconds", 0)
        cost = sr.get("cost_usd", 0)
        dur_str = f"{duration / 60:.1f}m" if duration >= 60 else f"{duration:.1f}s"
        cost_str = f"${cost:.2f}" if cost > 0 else "-"
        errors = [str(e) for e in (sr.get("errors") or [])][:5]
        summary = sr.get("summary") or {}
        error_count = summary.get("error_count")
        if not isinstance(error_count, int) or isinstance(error_count, bool):
            error_count = len(sr.get("errors") or [])
        step = sr.get("step", "unknown")
        row = {
            "step": step,
            "duration": dur_str,
            "cost": cost_str,
            "status": sr.get("status", "unknown"),
            "timestamp": sr.get("timestamp", ""),
            # #305: the degradation channel
            "error_count": error_count,
            "errors": errors,
            "skipped_reason": str(skip_reasons.get(step, "")),
        }
        # #718: the not-analyzed census, present-only — the per-reason
        # counts the Go HTML row renders (a skipped-units scan must never
        # read identical to a fully-analyzed one on ANY surface); the
        # reader validates the shape, a hostile summary never fabricates
        from core.scan_census import census_from_step_summary
        _census = census_from_step_summary(summary)
        if _census:
            row["not_analyzed"] = _census
        # #700: the diagnostic channel, present-only
        tu = sr.get("token_usage")
        if isinstance(tu, dict):
            if tu.get("cost_incomplete") is True:
                row["cost_incomplete"] = True
            _unpriced = tu.get("unpriced_models")
            if isinstance(_unpriced, list) and _unpriced:
                row["unpriced_models"] = [str(m) for m in _unpriced]
            # F1 (the fable r1 catch): BOTH unpriced kinds ride — a
            # cache-only incompleteness names its model in the artifact
            # (unpriced_cache_models), and the #605 sentinel marks the
            # accounting error — neither may render as the false
            # "unattributable" shape at the HTML boundary
            _unpriced_cache = tu.get("unpriced_cache_models")
            if isinstance(_unpriced_cache, list) and _unpriced_cache:
                row["unpriced_cache_models"] = [str(m) for m in _unpriced_cache]
            if tu.get("accounting_error") is True:
                row["accounting_error"] = True
        _skipped = summary.get("signals_skipped_unknown_unit")
        if isinstance(_skipped, int) and not isinstance(_skipped, bool) \
                and _skipped > 0:
            row["signals_skipped_unknown_unit"] = _skipped
        _newly = summary.get("units_newly_reachable")
        if isinstance(_newly, int) and not isinstance(_newly, bool) \
                and _newly > 0:
            row["units_newly_reachable"] = _newly
        discovery = summary.get("discovery")
        if isinstance(discovery, dict):
            _excluded: list[str] = []
            for lang, stats in (discovery.get("per_language") or {}).items():
                if not isinstance(stats, dict):
                    continue
                n = stats.get("directories_excluded")
                # F2 (the fable r1 catch): > 0, consistent with the sibling
                # counters — the real scanner writes 0 on a clean repo and
                # a carried zero would break the clean-row contract in
                # production (the fixture-only control missed it)
                if isinstance(n, int) and not isinstance(n, bool) and n > 0:
                    _excluded.append(f"{lang} {n}")
            if _excluded:
                # the #600 contract: per-language segments only — the
                # cross-language "total" measures prune observations, not
                # unique excluded directories, and is never fabricated.
                # DISPLAY-READY and SORTED here (the row's own convention:
                # step/duration/cost pre-format too) — the Go consumer
                # joins in order, sorts nothing, imports nothing.
                row["excluded_directories"] = sorted(_excluded)
        rows.append(row)
    return rows


def _mark_dt_bridge_failure(rows: list[dict], reasons: list[str]) -> list[dict]:
    """#888 F1: the dynamic-test BRIDGE drop gets an artifact marker.

    #714 wrapped `cmd_report_data`'s two dt-bridge reads
    (dynamic_test_results.json + pipeline_output.json) — which were BARE —
    in `except Exception`, so an OPTIONAL bridge can no longer kill the
    HTML deliverable. Right call, but on these two sites the widening
    newly swallows `JSONDecodeError`/`OSError` too, and TRUNCATION is the
    reachable class for dynamic_test_results.json: utilities/dynamic_tester
    writes it NON-atomically (open_utf8 + json.dump, not write_json), so a
    SIGKILL/OOM/disk-full mid-write leaves a truncated file (its
    ensure_ascii=False makes a bad byte the unreachable class instead).
    Base failed loudly (rc=2); the degrade alone returned rc=0 with
    `dynamic_test_status: ""` on every finding — indistinguishable from
    "dynamic tests never ran" — beside a `dynamic-test / $0.50 / success`
    step row, with no key anywhere in report_data recording the drop. That
    is the artifact contradiction the #216/#605 marker doctrine forbids:
    an incomplete step never renders as a plain "$0.50 / success".

    So the degrade STAYS and stops being silent. The `dynamic-test` row
    degrades to `partial` and names the unreadable file in `errors` — the
    #305 degradation channel the HTML status cell (StatusColor's orange
    `partial` arm) and sarif.go already read, so `executionSuccessful`
    goes false and the reason rides a notification: no new Go field, no
    new template, no new schema key. `error_count` is deliberately NOT
    touched — it counts UNIT errors, and a sidecar read failure is not
    one; inflating it would fabricate a count.

    PRESENT-ONLY, the #700 convention: with no reasons the rows are
    returned untouched, so a clean run's payload stays byte-identical, and
    a GENUINELY ABSENT sidecar (the bridge simply never applied) records
    nothing. When the dt step's own report never landed — the SIGKILL
    shape proper, where the non-atomic write dies inside `step_context`
    before it is written — the row is synthesised as `partial` with no
    fabricated cost or duration, rather than letting the drop go
    unrecorded for want of a row to mark.
    """
    if not reasons:
        return rows
    already_degraded = ("error", "partial", "interrupted")
    marked = False
    for row in rows:
        if row.get("step") != "dynamic-test":
            continue
        marked = True
        if row.get("status") not in already_degraded:
            row["status"] = "partial"
        # FIRST, then the step's own errors, under the same 5-entry cap the
        # projection applies (a pathological step must not balloon the
        # report payload): a step already carrying five unit errors must
        # not push the bridge reason out of the artifact.
        row["errors"] = (
            list(reasons) + [str(e) for e in (row.get("errors") or [])])[:5]
    if not marked:
        rows.append({
            "step": "dynamic-test",
            # no cost or duration is attributed to a step whose own report
            # never landed — "-" is the projection's own unknown marker
            "duration": "-",
            "cost": "-",
            "status": "partial",
            "timestamp": "",
            "error_count": 0,
            "errors": list(reasons)[:5],
            "skipped_reason": "",
        })
    return rows


def _linkify_finding_refs(remediation_html: str, finding_numbers: Iterable[int]) -> str:
    """#711: linkify the model's #N finding references into the
    same-document anchors the Go render boundary now accepts.

    The contract (cli.py here is the PRODUCER; the Go remediationPolicy in
    apps/openant-cli/internal/report/types.go is the CONSUMER): the href is
    EXACTLY ``#finding-<N>`` and the class is EXACTLY ``finding-ref`` —
    the sanitizer's allowlist admits only those two shapes (a foreign class
    or any non-finding href dies there), and both templates render the
    matching ``id="finding-N"`` anchors on the finding <details>. Until
    #711 the consumer dropped the whole anchor and these links rendered as
    plain text.

    ``finding_numbers`` is the report's AUTHORITATIVE anchor set (the
    ``number`` of every finding, which is exactly the set of
    ``id="finding-N"`` targets the templates emit) and is REQUIRED: #876 —
    linkifying every ``#\\d+`` turned inert prose into DEAD links (a hex
    colour ``#336699``, an out-of-range ``#9999``) and MISDIRECTING ones
    (``line #42`` -> finding #42), which in a security report is worse than
    no affordance at all. A ``#N`` with no finding N stays plain text.
    """
    import re as _re

    # #876: compare the EXACT decimal spelling the template id uses — not
    # int(), which equates `#04` with `#finding-04` (no such id) and, worse,
    # accepts Unicode digits (``int('\u0664') == 4``).
    _ids = {str(n) for n in finding_numbers}

    def _linkify_finding(m):
        num = m.group(1)
        if num not in _ids:
            # not a finding reference — leave the matched text untouched
            return m.group(0)
        return f'<a href="#finding-{num}" class="finding-ref">#{num}</a>'

    # #711 (the fable-r1 D1 catch): the negative lookbehind — a numeric
    # character reference (&#39;, &#8217; …) is NOT a finding reference;
    # pre-lookbehind, its digits linkified into a misdirecting LIVE link
    # once the render boundary started keeping the anchors (Python's own
    # html.escape emits &#39;, so this is the common shape in model-emitted
    # remediation HTML).
    # #876: the digit class is ASCII ``[0-9]``, matching the consumer's
    # ``^#finding-[0-9]+$`` gate exactly. ``\d`` also matched every Unicode
    # decimal digit (``#\u0664``), whose href the sanitizer then strips —
    # leaving a link-STYLED, non-navigable ``<a class="finding-ref">``.
    # HONEST NOTE: given the exact-spelling gate above, this class is the
    # SECOND layer — no ``finding_numbers`` value can str() to a non-ASCII
    # digit, so the two are output-equivalent TODAY and only the pair's
    # mutants diverge (an int()-keyed gate needs this class; this class with
    # a str gate is redundant). Kept because the contract is cross-language:
    # the producer's class should SAY what the consumer admits.
    return _re.sub(r'(?<!&)#([0-9]+)', _linkify_finding, remediation_html)


def _load_step_reports(directory: str) -> list[dict]:
    """Load all {step}.report.json files from a directory.

    Used by standalone commands (build-output, report) to feed
    cost/duration data into pipeline_output.json.
    """
    import glob
    reports = []
    for path in glob.glob(os.path.join(directory, "*.report.json")):
        try:
            data = read_json(path)
        except Exception as e:
            # #714 (#257's pattern, the report-data loader): the glob
            # catches diff_filter.report.json — the very file the scanner,
            # the parse CLI and the reporter degrade elsewhere — and a
            # bad-encoding step report raised UnicodeDecodeError (a
            # ValueError, outside the old narrow clause) out of
            # build-output / report / report-data, killing the deliverable
            # on an optional cost/duration sidecar. Skip the one file.
            print(f"WARNING: could not read {path}: {e}", file=sys.stderr)
            continue
        # the shape filter (single home): every consumer calls .get() on
        # each element — a non-dict report (B1's class) degrades to
        # skipped here rather than AttributeError at four call sites
        if isinstance(data, dict):
            reports.append(data)
    return reports


def cmd_scan(args):
    """Scan a repository end-to-end."""
    from core.scanner import scan_repository
    from core.schemas import success, error

    output_dir = args.output or tempfile.mkdtemp(prefix="open_ant_")

    try:
        # Resolve multi-language selection BEFORE scanning so an invalid flag
        # combination fails fast rather than after a full parse.
        _selection = _select_languages_for(args)

        result = scan_repository(
            repo_path=args.repo,
            output_dir=output_dir,
            language=args.language or "auto",
            languages=_selection.selected if _selection else None,
            excluded_languages=dict(_selection.excluded) if _selection else None,
            strict_languages=getattr(args, "strict_languages", False),
            processing_level=args.level,
            verify=args.verify,
            generate_context=not args.no_context,
            generate_report=not args.no_report,
            skip_tests=not args.no_skip_tests,
            limit=args.limit,
            llm_config_name=args.llm_config,
            enhance=not args.no_enhance,
            enhance_mode=args.enhance_mode,
            dynamic_test=args.dynamic_test,
            workers=args.workers,
            backoff_seconds=args.backoff,
            repo_name=getattr(args, "repo_name", None),
            repo_url=getattr(args, "repo_url", None),
            commit_sha=getattr(args, "commit_sha", None),
            diff_manifest=getattr(args, "diff_manifest", None),
            library_mode=getattr(args, "library_mode", False),
            llm_reachability=getattr(args, "llm_reachability", False),
            llm_reachability_max_code_bytes=getattr(
                args, "llm_reachability_max_code_bytes", 1500
            ),
        )

        scan_payload = result.to_dict()
        # Surface the diff block on the envelope so the Go CLI banner can
        # render an "Incremental: base..head" line on success. The block
        # is the same one written into pipeline_output.json by reporter.py.
        # #323: the reachability block rides the same pattern — the blackout
        # advisory previously reached no deterministic human/CI surface (the
        # terminal was silent, the envelope carried nothing).
        if result.pipeline_output_path and os.path.exists(result.pipeline_output_path):
            try:
                po = read_json(result.pipeline_output_path)
                diff_block = po.get("diff")
                if isinstance(diff_block, dict) and diff_block.get("mode") == "incremental":
                    scan_payload["diff"] = diff_block
                reach_block = _reachability_envelope_block(po)
                if reach_block:
                    scan_payload["reachability"] = reach_block
            except (json.JSONDecodeError, OSError):
                pass
        _output_json(success(scan_payload))

        # Exit 1 if vulnerabilities found
        if result.metrics.vulnerable > 0 or result.metrics.bypassable > 0:
            return 1
        return 0

    except Exception as e:
        _output_json(error(str(e)))
        return 2


def _select_languages_for(args):
    """LanguageSelection for this invocation, or None only for an explicit ``-l``.

    **`auto` now means every detected language, not the dominant one.** This is a
    deliberate behaviour change and it is the point of the feature: the request was
    "all languages we currently support should be detected in the repo and it
    should scan all of them, not just the main one" — a statement about what the
    tool does by default, which an opt-in flag does not satisfy.

    The machinery this needs already existed and was already reviewed:
    ``select_languages`` applies the file-count and share thresholds, always keeps
    the dominant language so a selection can never be empty, and
    ``report_exclusions`` prints any language it dropped. Only the early return
    here forced the legacy single-language path, so removing it is the whole
    inversion.

    Returns None only when the caller named a single language explicitly with
    ``-l <lang>``, which remains the escape hatch and the way to get the old
    behaviour.

    What changes for existing users: multi-language repositories now cost more to
    scan and produce more findings. That is the intended effect; the loud
    selection/exclusion banner is the mitigation, so the coverage change is never
    silent.
    """
    from core.parser_adapter import detect_languages
    explicit = getattr(args, "language", "auto") not in (None, "auto")
    multi = (getattr(args, "languages", None)
             or getattr(args, "all_languages", False)
             or getattr(args, "multi_language", False))
    if explicit and not multi:
        # #308: the -l path previously returned None BEFORE detection ran,
        # so the exclusion set was never computed — `excluded_languages: {}`
        # was indistinguishable from "genuinely nothing was excluded" while
        # identical --languages scans reported the gap. Build the selection
        # now so the exclusions are computed and reported; `selected` is the
        # named language only, so WHAT GETS SCANNED DOES NOT CHANGE (a
        # single-element selection takes the same legacy branch below).
        # ValueError (a source-free repo, or the language absent from it)
        # falls back to today's exit-0 behaviour — those are the only two
        # reachable raises (argparse constrains -l to supported languages).
        try:
            return resolve_language_selection(args, detect_languages(args.repo))
        except ValueError:
            return None

    return resolve_language_selection(args, detect_languages(args.repo))


def cmd_parse(args):
    """Parse a repository into a dataset."""
    from core.parser_adapter import _maybe_apply_diff_filter, parse_repository
    from core.schemas import ParseResult
    from core.schemas import success, error
    from core.step_report import step_context

    output_dir = args.output or tempfile.mkdtemp(prefix="open_ant_parse_")

    try:
        with step_context("parse", output_dir, inputs={
            "repo_path": os.path.abspath(args.repo),
            "language": args.language or "auto",
            "processing_level": args.level,
            "skip_tests": not args.no_skip_tests,
        }) as ctx:
            selection = _select_languages_for(args)

            if selection is not None and selection.is_multi:
                # Multi-language: fan out into <output_dir>/<lang>/, then merge
                # into the single dataset the rest of the pipeline consumes.
                from core.dataset_merge import (
                    merge_analyzer_outputs,
                    merge_datasets,
                    write_call_graph_index,
                )
                from core.parser_adapter import parse_repository_multi

                outcomes = parse_repository_multi(
                    repo_path=args.repo,
                    run_dir=output_dir,
                    languages=selection.selected,
                    processing_level=args.level,
                    skip_tests=not args.no_skip_tests,
                    name=getattr(args, "name", None),
                    fresh=getattr(args, "fresh", False),
                    library_mode=getattr(args, "library_mode", False),
                    strict=getattr(args, "strict_languages", False),
                )
                dataset_path = os.path.join(output_dir, "dataset.json")
                analyzer_path = os.path.join(output_dir, "analyzer_output.json")
                merge_stats = merge_datasets(outcomes, dataset_path)
                merge_analyzer_outputs(outcomes, analyzer_path)
                write_call_graph_index(
                    outcomes, os.path.join(output_dir, "call_graphs.json")
                )

                failed = [o for o in outcomes if not o.ok]
                result = ParseResult(
                    dataset_path=dataset_path,
                    analyzer_output_path=analyzer_path if os.path.exists(analyzer_path) else None,
                    units_count=merge_stats.total_units,
                    # Scalar stays the PRIMARY language for back-compat.
                    language=selection.primary,
                    processing_level=args.level,
                    languages=merge_stats.languages,
                    language_stats=merge_stats.units_per_language,
                    per_language={o.language: o.to_dict() for o in outcomes},
                    parse_errors=[o.to_dict() for o in failed],
                    excluded_languages=dict(selection.excluded),
                )
                _maybe_apply_diff_filter(
                    result, output_dir, getattr(args, "diff_manifest", None)
                )
            else:
                # NOTE: exclusions are attached AFTER this call — see below.
                # The one-language case is exactly when a coverage gap exists,
                # so the legacy branch must report it too.
                result = parse_repository(
                    repo_path=args.repo,
                    output_dir=output_dir,
                    # Honour an explicit single-language selection. `-l` is
                    # mutually exclusive with --languages, so args.language is
                    # ALWAYS "auto" here — using it silently re-detected the
                    # dominant language and parsed something the user did not
                    # ask for, while reporting success.
                    language=(
                        selection.selected[0] if selection and selection.selected
                        else (args.language or "auto")
                    ),
                    processing_level=args.level,
                    skip_tests=not args.no_skip_tests,
                    name=getattr(args, "name", None),
                    diff_manifest=getattr(args, "diff_manifest", None),
                    fresh=getattr(args, "fresh", False),
                    library_mode=getattr(args, "library_mode", False),
                )

            # Attach exclusions on BOTH branches. The multi-language branch
            # sets them when constructing its ParseResult; the single-language
            # branch gets them here, because parse_repository knows nothing
            # about selection policy.
            if selection is not None and not result.excluded_languages:
                result.excluded_languages = dict(selection.excluded)

            ctx.summary = {
                "total_units": result.units_count,
                "language": result.language,
                "processing_level": result.processing_level,
                "excluded_languages": result.excluded_languages,
            }
            # #600: the discovery block reaches the STANDALONE parse too —
            # both entry points construct parse.report.json.
            from core.scanner import _collect_discovery
            _probe = type("P", (), {})()
            _probe.per_language = getattr(result, "per_language", None)
            _probe.output_dir = output_dir
            _probe.language = getattr(result, "language", "unknown")
            ctx.summary["discovery"] = _collect_discovery(_probe)
            # Surface diff stats in the parse step report if present.
            diff_report = os.path.join(output_dir, "diff_filter.report.json")
            if os.path.exists(diff_report):
                try:
                    ctx.summary["diff_stats"] = read_json(diff_report)
                except Exception as e:
                    # #714 (#257's pattern, the `openant parse` twin of the
                    # scanner's F3 site): read_json opens strict UTF-8 — a
                    # bad-encoding diff_filter.report.json raised
                    # UnicodeDecodeError (a ValueError, outside the old
                    # narrow clause) out of the parse step_context, which
                    # re-raises — a SUCCESSFUL parse was reported to the
                    # operator and the Go CLI as rc=2 (status error) after
                    # every artifact was already written. The summary
                    # degrades to no diff_stats, the parse reports success.
                    print(f"WARNING: could not read {diff_report}: {e}",
                          file=sys.stderr)
            ctx.outputs = {
                "dataset_path": result.dataset_path,
                "analyzer_output_path": result.analyzer_output_path,
            }

        _output_json(success(result.to_dict()))
        return 0

    except Exception as e:
        _output_json(error(str(e)))
        return 2


def cmd_generate_context(args):
    """Generate application security context for a repository."""
    from pathlib import Path
    from context.application_context import (
        generate_application_context,
        save_context,
        format_context_for_prompt,
    )
    from core.schemas import success, error
    from core.step_report import step_context
    from utilities.llm import (
        binding_policy_summary,
        build_phase_registry,
        load_config_file,
        probe_registry_or_raise,
        resolve_llm_config,
    )

    # Default output to the CWD, NOT the scanned repo root: writing the context
    # into the checkout would let a later scan silently auto-load it as
    # finding-suppression config. Suppression must be an explicit operator act.
    output_path = args.output or os.path.join(os.getcwd(), "application_context.json")
    output_dir = os.path.dirname(os.path.abspath(output_path))

    try:
        with step_context("generate-context", output_dir, inputs={
            "repo_path": os.path.abspath(args.repo),
            "force": args.force,
        }) as ctx:
            # generate_application_context requires a PhaseBinding for the
            # app_context phase (model + adapter live in the binding, not
            # caller-side). Same registry idiom as the threat-model command.
            cf = load_config_file()
            registry = build_phase_registry(
                cf, resolve_llm_config(cf, getattr(args, "llm_config", None))
            )
            probe_registry_or_raise(registry)
            # #625: the effective policy rides the step's inputs — built
            # here because the registry exists only inside this block.
            ctx.inputs["llm"] = binding_policy_summary(registry, "app_context")
            app_context = generate_application_context(
                Path(args.repo),
                registry.get("app_context"),
                force_regenerate=args.force,
            )
            # generate_application_context returns None when the LLM yields an
            # incomplete context; surface a clear message instead of letting
            # save_context(None) raise an opaque asdict() error.
            if app_context is None:
                _output_json(error("Could not generate application context (LLM returned an incomplete result)."))
                return 2
            save_context(app_context, Path(output_path))

            ctx.summary = {
                "application_type": app_context.application_type,
                "confidence": app_context.confidence,
                "source": app_context.source,
            }
            ctx.outputs = {"app_context_path": os.path.abspath(output_path)}

        result = {
            "app_context_path": os.path.abspath(output_path),
            "application_type": app_context.application_type,
            "purpose": app_context.purpose,
            "confidence": app_context.confidence,
            "source": app_context.source,
        }

        if args.show_prompt:
            result["prompt_format"] = format_context_for_prompt(app_context)

        _output_json(success(result))
        return 0

    except Exception as e:
        _output_json(error(str(e)))
        return 2


def cmd_enhance(args):
    """Enhance a dataset with security context."""
    from core.enhancer import enhance_dataset
    from core.schemas import success, error
    from core.step_report import step_context
    from core import tracking

    tracking.reset_tracking()

    # Default output path: same dir as input, with _enhanced suffix
    if args.output:
        output_path = args.output
    else:
        base, ext = os.path.splitext(args.dataset)
        output_path = f"{base}_enhanced{ext}"

    output_dir = os.path.dirname(os.path.abspath(output_path))

    try:
        with step_context("enhance", output_dir, inputs={
            "dataset_path": os.path.abspath(args.dataset),
            "analyzer_output_path": os.path.abspath(args.analyzer_output) if args.analyzer_output else None,
            "repo_path": os.path.abspath(args.repo_path) if args.repo_path else None,
            "mode": args.mode,
        }) as ctx:
            result = enhance_dataset(
                dataset_path=args.dataset,
                output_path=output_path,
                analyzer_output_path=args.analyzer_output,
                repo_path=args.repo_path,
                mode=args.mode,
                checkpoint_path=args.checkpoint,
                llm_config_name=args.llm_config,
                workers=args.workers,
                backoff_seconds=args.backoff,
                limit=args.limit,
            )

            ctx.summary = {
                "units_enhanced": result.units_enhanced,
                "error_count": result.error_count,
                "classifications": result.classifications,
                "mode": args.mode,
                # #611: the three-bucket identity's own fields — the SAME
                # keys the scanner's step summary threads (both writers;
                # getattr for stub-result callers like the limit test's)
                "incomplete_count": getattr(result, "incomplete_count", 0),
                "total_units": getattr(result, "total_units", 0),
            }
            if result.error_summary:
                ctx.summary["error_summary"] = result.error_summary
            # #615: the degenerate-exit kind histogram — FLAT, a sibling
            # of the error_summary gate (NOT nested inside it: a zero-error
            # run with incompletes carries the histogram too; the scanner's
            # writer is the same shape)
            if getattr(result, "incomplete_summary", None):
                ctx.summary["incomplete_summary"] = result.incomplete_summary
            ctx.outputs = {
                "enhanced_dataset_path": result.enhanced_dataset_path,
            }

        _output_json(success(result.to_dict()))
        return 0

    except Exception as e:
        _output_json(error(str(e)))
        return 2


def cmd_analyze(args):
    """Run vulnerability analysis on a dataset.

    With --verify, chains Stage 1 detection into Stage 2 verification
    automatically (convenience shortcut for ``analyze`` + ``verify``).
    """
    from core.analyzer import run_analysis
    from core.schemas import success, error
    from core.step_report import step_context
    from core import tracking

    tracking.reset_tracking()

    output_dir = args.output or tempfile.mkdtemp(prefix="open_ant_analyze_")

    exploitable_filter = "all" if args.exploitable_all else ("strict" if args.exploitable_only else None)

    # Application context is used ONLY when the operator passes it explicitly.
    # Auto-discovering it from the scanned repo (or stale output dirs) would let
    # repo-supplied config silently suppress findings — an explicit act only.
    app_context_path = args.app_context

    try:
        with step_context("analyze", output_dir, inputs={
            "dataset_path": os.path.abspath(args.dataset),
            "llm_config": args.llm_config,
            "exploitable_filter": exploitable_filter,
            "limit": args.limit,
        }) as ctx:
            result = run_analysis(
                dataset_path=args.dataset,
                output_dir=output_dir,
                analyzer_output_path=args.analyzer_output,
                app_context_path=app_context_path,
                repo_path=args.repo_path,
                limit=args.limit,
                llm_config_name=args.llm_config,
                exploitable_filter=exploitable_filter,
                workers=args.workers,
                checkpoint_path=getattr(args, "checkpoint", None),
                backoff_seconds=args.backoff,
            )

            # #718 (the r1-F3 catch): the standalone analyze step report
            # carries the census too — this is the ONLY path where
            # --exploitable fires, so without it the classification-drop
            # class reached no step report, no HTML row, no SARIF
            _na = getattr(result, "not_analyzed", None)
            ctx.summary = {"not_analyzed": _na} if _na else {}
            ctx.summary.update({
                "total_units": result.metrics.total,
                "analyzed": result.metrics.total - result.metrics.errors,
                "verdicts": {
                    "vulnerable": result.metrics.vulnerable,
                    "bypassable": result.metrics.bypassable,
                    "inconclusive": result.metrics.inconclusive,
                    "protected": result.metrics.protected,
                    "safe": result.metrics.safe,
                    "errors": result.metrics.errors,
                },
            })
            ctx.outputs = {
                "results_path": result.results_path,
            }

        # If --verify, chain into Stage 2
        if args.verify:
            if not args.analyzer_output:
                print("[Analyze] WARNING: --verify requires --analyzer-output. "
                      "Skipping verification.", file=sys.stderr)
            else:
                from core.verifier import run_verification
                from core.schemas import verify_step_summary
                with step_context("verify", output_dir, inputs={
                    "results_path": result.results_path,
                    "analyzer_output_path": os.path.abspath(args.analyzer_output),
                }) as vctx:
                    vresult = run_verification(
                        results_path=result.results_path,
                        output_dir=output_dir,
                        analyzer_output_path=args.analyzer_output,
                        app_context_path=app_context_path,
                        repo_path=args.repo_path,
                        workers=args.workers,
                        backoff_seconds=args.backoff,
                        # Propagate --llm-config so the chained verify stage
                        # uses the same configured model as analyze, not the default.
                        llm_config_name=args.llm_config,
                    )

                    # #300: the shared seven-field construction — the
                    # standalone path previously omitted needs_review /
                    # error_count (the pipeline's summary had them), so the
                    # command a user runs directly was strictly less
                    # informative. One helper so the sites cannot drift.
                    vctx.summary = verify_step_summary(vresult)
                    vctx.outputs = {
                        "verified_results_path": vresult.verified_results_path,
                    }

                _output_json(success(vresult.to_dict()))
                if vresult.confirmed_vulnerabilities > 0:
                    return 1
                return 0

        _output_json(success(result.to_dict()))

        # Exit 1 if vulnerabilities found
        if result.metrics.vulnerable > 0 or result.metrics.bypassable > 0:
            return 1
        return 0

    except Exception as e:
        _output_json(error(str(e)))
        return 2


def cmd_verify(args):
    """Run Stage 2 attacker-simulation verification on Stage 1 results."""
    from core.verifier import run_verification
    from core.schemas import success, error, verify_step_summary
    from core.step_report import step_context
    from core import tracking

    tracking.reset_tracking()

    output_dir = args.output or tempfile.mkdtemp(prefix="open_ant_verify_")

    # Application context is used ONLY when the operator passes it explicitly
    # (see the analyze command for the rationale — no silent auto-discovery).
    app_context_path = args.app_context

    try:
        with step_context("verify", output_dir, inputs={
            "results_path": os.path.abspath(args.results),
            "analyzer_output_path": os.path.abspath(args.analyzer_output),
            "app_context_path": os.path.abspath(app_context_path) if app_context_path else None,
            "repo_path": os.path.abspath(args.repo_path) if args.repo_path else None,
        }) as ctx:
            result = run_verification(
                results_path=args.results,
                output_dir=output_dir,
                analyzer_output_path=args.analyzer_output,
                app_context_path=app_context_path,
                repo_path=args.repo_path,
                workers=args.workers,
                checkpoint_path=getattr(args, "checkpoint", None),
                backoff_seconds=args.backoff,
                llm_config_name=args.llm_config,
            )

            # #300: the shared seven-field construction (see the chained
            # verify site above) — needs_review / error_count included, so
            # #285's status derivation finds its required key here too.
            ctx.summary = verify_step_summary(result)
            ctx.outputs = {
                "verified_results_path": result.verified_results_path,
            }

        _output_json(success(result.to_dict()))

        # Exit 1 if confirmed vulnerabilities
        if result.confirmed_vulnerabilities > 0:
            return 1
        return 0

    except Exception as e:
        _output_json(error(str(e)))
        return 2



def _discovery_from_step_reports(step_reports):
    """#600: the discovery block recorded by the parse step's summary —
    forwarded to the standalone build-output/report pipeline-output
    constructions (both load step reports; the block lives there, no
    re-derivation needed). BEST-EFFORT: the parse report must sit in the
    loaded step-reports directory (the same one the costs/durations read);
    a parse output elsewhere drops the block (present-only downstream)."""
    for sr in step_reports or []:
        if isinstance(sr, dict) and sr.get("step") == "parse":
            summary = sr.get("summary") or {}
            block = summary.get("discovery")
            if isinstance(block, dict) and block:
                return block
    return None

def _attacker_model_from_step_reports(step_reports):
    """#621: the attacker-model descriptor recorded by the verify step's
    summary — forwarded to the standalone build-output/report pipeline-output
    constructions exactly the #600 discovery way (the step report is the
    carrier; no re-derivation). BEST-EFFORT: absent summary (verify skipped /
    never ran / an old scan) stays absent — present-only downstream, rendered
    "not recorded" by the summary's honest-absence rule."""
    for sr in step_reports or []:
        if isinstance(sr, dict) and sr.get("step") == "verify":
            summary = sr.get("summary") or {}
            block = summary.get("attacker_model")
            if isinstance(block, dict) and block:
                return block
    return None

def cmd_build_output(args):
    """Build pipeline_output.json from analysis results."""
    from core.reporter import build_pipeline_output
    from core.schemas import success, error
    from core.step_report import step_context

    output_dir = os.path.dirname(os.path.abspath(args.output))

    # Load existing step reports for cost/duration data
    results_dir = os.path.dirname(os.path.abspath(args.results))
    step_reports = _load_step_reports(results_dir)

    try:
        with step_context("build-output", output_dir, inputs={
            "results_path": os.path.abspath(args.results),
        }) as ctx:
            path, findings_count = build_pipeline_output(
                results_path=args.results,
                output_path=args.output,
                repo_name=args.repo_name,
                repo_url=args.repo_url,
                language=args.language,
                commit_sha=args.commit_sha,
                application_type=args.app_type or "unknown",
                processing_level=args.processing_level,
                step_reports=step_reports,
                discovery=_discovery_from_step_reports(step_reports),
                attacker_model=_attacker_model_from_step_reports(step_reports),
            )

            ctx.outputs = {"pipeline_output_path": path}

        _output_json(success({"pipeline_output_path": path, "findings_count": findings_count}))
        return 0

    except Exception as e:
        _output_json(error(str(e)))
        return 2


def cmd_dynamic_test(args):
    """Run Docker-isolated dynamic exploit testing."""
    from core.dynamic_tester import run_tests
    from core.schemas import success, error, dynamic_test_step_summary
    from core.step_report import step_context
    from core import tracking

    tracking.reset_tracking()

    output_dir = args.output or tempfile.mkdtemp(prefix="openant_dyntest_")

    try:
        with step_context("dynamic-test", output_dir, inputs={
            "pipeline_output_path": os.path.abspath(args.pipeline_output),
            "max_retries": args.max_retries,
        }) as ctx:
            result = run_tests(
                pipeline_output_path=args.pipeline_output,
                output_dir=output_dir,
                max_retries=args.max_retries,
                repo_path=getattr(args, "repo_path", None),
                llm_config_name=args.llm_config,
            )

            ctx.summary = dynamic_test_step_summary(result)
            ctx.outputs = {
                "results_json_path": result.results_json_path,
                "results_md_path": result.results_md_path,
            }

        _output_json(success(result.to_dict()))

        if result.confirmed > 0:
            return 1
        return 0

    except Exception as e:
        _output_json(error(str(e)))
        return 2


def cmd_patch(args):
    """Generate and evaluate a candidate remediation for a Finding or a known CVE."""
    from core.patch import run_patch, run_patch_cve
    from core.schemas import success, error
    from core.step_report import step_context
    from utilities.autopatcher import progress
    from utilities.autopatcher.context_budget import ContextBudgetController

    # Presentation only -- configured once, at the very top, before any
    # pipeline work: --quiet wins over --verbose (see progress.configure's
    # own docstring), matching the Go CLI's own --quiet/--verbose
    # precedence. Read by pipeline.py/llm_client.py/the repository parser
    # as module-global state for the rest of this process -- see
    # utilities/autopatcher/progress.py's module docstring for why a
    # global, not a threaded parameter, is the smallest correct design
    # here.
    progress.configure(
        verbose=bool(getattr(args, "verbose", False)),
        quiet=bool(getattr(args, "quiet", False)),
    )

    finding_id = getattr(args, "finding_id", None)
    cve = getattr(args, "cve", None)

    if bool(finding_id) == bool(cve):
        _output_json(error("exactly one of --finding-id or --cve is required"))
        return 2

    if cve and not args.repo_root:
        _output_json(error("--cve requires --repo-root"))
        return 2

    if finding_id and not args.pipeline_output:
        _output_json(error("pipeline_output is required when using --finding-id"))
        return 2

    output_dir = args.output or tempfile.mkdtemp(prefix="openant_patch_")

    # Fix B: --context-budget-policy/--max-context-budget-windows no longer
    # gate whether resolved repository evidence reaches an LLM call -- that
    # is now always bounded by the real per-call technical capacity of the
    # active model (see utilities.autopatcher.technical_capacity), never by
    # an arbitrary "budget window" count. Both flags are still ACCEPTED
    # (so an existing script/CI invocation that already passes them keeps
    # working) but are otherwise inert here -- see patch_p.add_argument(...)
    # above for the full deprecation help text. A single, one-time notice
    # fires on this process's stderr whenever either was explicitly passed,
    # so a caller relying on the old numeric behavior finds out immediately
    # rather than silently getting different (correct) behavior.
    if getattr(args, "context_budget_policy", None) is not None or getattr(
        args, "max_context_budget_windows", None
    ) is not None:
        print(
            "warning: --context-budget-policy/--max-context-budget-windows no longer "
            "control whether repository evidence reaches an LLM call -- that is now "
            "always bounded by the model's real technical context capacity. Both "
            "flags are accepted for compatibility but have no further effect.",
            file=sys.stderr,
        )
    budget_controller = ContextBudgetController()
    compare_existing_tests = bool(getattr(args, "compare_existing_tests", False))

    try:
        if cve:
            with step_context("patch", output_dir, inputs={"cve": cve}) as ctx:
                result = run_patch_cve(
                    cve_id=cve,
                    repo_root=args.repo_root,
                    output_dir=output_dir,
                    budget_controller=budget_controller,
                    compare_existing_tests=compare_existing_tests,
                )
                ctx.outputs = {
                    "vulnerability_path": result.vulnerability_path,
                    "trust_report_path": result.trust_report_path,
                }
        else:
            with step_context("patch", output_dir, inputs={
                "pipeline_output_path": os.path.abspath(args.pipeline_output),
                "finding_id": finding_id,
            }) as ctx:
                result = run_patch(
                    pipeline_output_path=args.pipeline_output,
                    finding_id=finding_id,
                    output_dir=output_dir,
                    repo_root=args.repo_root,
                    budget_controller=budget_controller,
                    compare_existing_tests=compare_existing_tests,
                )
                ctx.outputs = {
                    "vulnerability_path": result.vulnerability_path,
                    "trust_report_path": result.trust_report_path,
                }

        _output_json(success(result.to_dict()))
        return 0

    except Exception as e:
        _output_json(error(str(e)))
        return 2


def _default_report_output(results_path: str, fmt: str) -> str:
    """Derive a sensible default output path based on format."""
    reports_dir = os.path.join(os.path.dirname(os.path.abspath(results_path)), "final-reports")
    defaults = {
        "html": os.path.join(reports_dir, "report.html"),
        "csv": os.path.join(reports_dir, "report.csv"),
        "summary": os.path.join(reports_dir, "report.md"),
        "disclosure": os.path.join(reports_dir, "disclosures"),
    }
    return defaults.get(fmt, os.path.join(reports_dir, "report"))


def cmd_report(args):
    """Generate reports from analysis results.

    Accepts either a ``pipeline_output.json`` (via ``--pipeline-output``) or
    a raw ``results.json`` as positional argument.  For summary/disclosure
    formats, ``pipeline_output.json`` is required; if only results are given,
    it is built automatically.
    """
    from core.reporter import (
        build_pipeline_output,
        generate_csv_report,
        generate_summary_report,
        generate_disclosure_docs,
    )
    from core.schemas import success, error
    from core.step_report import step_context

    fmt = args.format
    output_path = args.output or _default_report_output(args.results, fmt)
    output_dir = os.path.dirname(os.path.abspath(output_path))

    # Check if dynamic tests have been run (for summary/disclosure formats)
    if fmt in ("summary", "disclosure") and not getattr(args, "skip_dt_check", False):
        results_dir = os.path.dirname(os.path.abspath(args.results))
        dt_results_path = os.path.join(results_dir, "dynamic_test_results.json")
        if not os.path.exists(dt_results_path):
            print(
                "\nDynamic tests haven't been run yet.\n"
                "If this is intentional, press Y to generate reports without dynamic test data.\n"
                "Otherwise, run 'openant dynamic-test' first.\n",
                file=sys.stderr,
            )
            if not sys.stdin.isatty():
                # Non-interactive (Go CLI pipes stdin) — continue silently.
                answer = "y"
            else:
                sys.stderr.write("[Y/n] ")
                sys.stderr.flush()
                try:
                    answer = sys.stdin.readline().strip().lower()
                except (EOFError, KeyboardInterrupt):
                    answer = "n"
            if answer not in ("y", "yes", ""):
                print("Aborted. Run 'openant dynamic-test' first.", file=sys.stderr)
                return 0

    try:
        with step_context("report", output_dir, inputs={
            "results_path": os.path.abspath(args.results),
            "format": fmt,
        }) as ctx:
            # For summary/disclosure, we need pipeline_output.json
            pipeline_output_path = args.pipeline_output
            if fmt in ("summary", "disclosure") and not pipeline_output_path:
                # Auto-build pipeline_output from results, with step report data
                results_dir = os.path.dirname(os.path.abspath(args.results))
                step_reports = _load_step_reports(results_dir)
                pipeline_output_path = os.path.join(output_dir, "pipeline_output.json")
                build_pipeline_output(
                    results_path=args.results,
                    output_path=pipeline_output_path,
                    repo_name=args.repo_name,
                    step_reports=step_reports,
                    discovery=_discovery_from_step_reports(step_reports),
                    attacker_model=_attacker_model_from_step_reports(step_reports),
                )

            if fmt == "html":
                # HTML reports are now rendered by the Go CLI via report-data.
                # This code path should not be reached — Go handles html directly.
                _output_json(error("HTML reports are generated by the Go CLI. Use 'openant report -f html' instead."))
                return 2
            elif fmt == "csv":
                if not args.dataset:
                    _output_json(error("--dataset is required for CSV reports"))
                    return 2
                result = generate_csv_report(args.results, args.dataset, output_path)
            elif fmt == "summary":
                result = generate_summary_report(
                    pipeline_output_path, output_path,
                    llm_config_name=args.llm_config,
                )
            elif fmt == "disclosure":
                result = generate_disclosure_docs(
                    pipeline_output_path, output_path,
                    llm_config_name=args.llm_config,
                )
            else:
                _output_json(error(f"Unknown format: {fmt}"))
                return 2

            ctx.summary = {"format": fmt}
            ctx.outputs = {"output_path": output_path}

        _output_json(success(result.to_dict()))
        return 0

    except Exception as e:
        _output_json(error(str(e)))
        return 2


def cmd_checkpoint_status(args):
    """Report checkpoint status for a checkpoint directory.

    Internal subcommand — not user-facing. Called by the Go CLI to get
    accurate completed/errored counts by reading actual checkpoint files.
    """
    from core.checkpoint import StepCheckpoint
    from core.schemas import success, error

    checkpoint_dir = args.checkpoint_dir
    if not os.path.isdir(checkpoint_dir):
        _output_json(error(f"Checkpoint directory not found: {checkpoint_dir}"))
        return 2

    try:
        status = StepCheckpoint.status(checkpoint_dir)
        _output_json(success(status))
        return 0
    except Exception as e:
        _output_json(error(str(e)))
        return 2


def _unrecognized_verdict_rows(findings, verdict_order):
    """#679: the off-enum rows — a verdict matching no canonical group
    (and NOT the canonical 'error' spelling, which Stage-1 stamps for
    analysis failures — those are RECOGNIZED). They were dropped entirely
    (the omission surface of the false-clean); a local ERROR display
    group makes them visible without touching the enum."""
    known = set(verdict_order) | {"error"}
    return [f for f in findings if f.get("verdict") not in known]


def _remediation_for_unrecognized(actionable, error_rows):
    """#679: the honest remediation message — the false-clean text is
    suppressed when unclassifiable rows exist (either the canonical
    error verdict or an off-enum spelling)."""
    if not actionable and not error_rows:
        return "<p>No vulnerabilities or security concerns found. All code units are either safe or properly protected.</p>"
    if not actionable and error_rows:
        n_err = sum(1 for f in error_rows if f.get("verdict") == "error")
        n_unknown = len(error_rows) - n_err
        parts = []
        if n_err:
            parts.append(f"{n_err} errored")
        if n_unknown:
            parts.append(f"{n_unknown} with an unrecognized verdict")
        return ("<p>No actionable findings, but "
                f"{', '.join(parts)} unit(s) were not classified. "
                "Review them manually.</p>")
    return None  # the actionable path takes the LLM call


def cmd_report_data(args):
    """Prepare pre-computed report data as JSON for the Go HTML renderer.

    Internal subcommand — not user-facing. Called by the Go CLI to get
    all data needed to render the HTML overview report.

    Outputs a JSON blob with stats, chart data, findings, remediation HTML,
    and step reports — everything display-ready.
    """
    from core.schemas import success, error
    from core.step_report import step_context
    from utilities.llm_client import get_global_tracker
    from utilities.llm import (
        build_phase_registry,
        load_config_file,
        resolve_llm_config,
        simple_text,
    )

    results_path = args.results
    dataset_path = args.dataset

    if not dataset_path:
        _output_json(error("--dataset is required for report-data"))
        return 2

    results_dir = os.path.dirname(os.path.abspath(results_path))

    try:
        with step_context("report-data", results_dir, inputs={
            "results_path": os.path.abspath(results_path),
            "dataset_path": os.path.abspath(dataset_path),
        }) as ctx:
            # Load data
            experiment = read_json(results_path)
            # fa17 TRUST BOUNDARY: normalize model-supplied `results` to dicts-only
            # once at load. This also fixes the total_units stat below —
            # `len(experiment.get("results", []))` now counts the filtered list
            # (matching len(findings)) instead of the raw, poisoned array.
            normalize_results(experiment)
            dataset = read_json(dataset_path)

            # --- Load dynamic test results if available ---
            # Dynamic tests use VULN-XXX IDs from pipeline_output.json,
            # but report-data works with route_keys from results_verified.json.
            # Bridge by reconstructing route_key = location.file + ":" + location.function
            # (location.function is the bare name; file+":"+function == route_key, D3b).
            dt_by_route_key = {}
            # #888 F1: the bridge's read/shape failures, collected so the
            # drop reaches the ARTIFACT and not only stderr (the WARNING is
            # streamed by the Go wrapper but does not survive into the
            # report a CI consumer keeps). Empty on every clean run.
            dt_bridge_errors: list[str] = []
            dt_path = os.path.join(results_dir, "dynamic_test_results.json")
            po_path = os.path.join(results_dir, "pipeline_output.json")
            if os.path.exists(dt_path) and os.path.exists(po_path):
                # #714 (#257's pattern): BOTH reads of this optional pair
                # were bare — a bad-encoding or non-dict file raised past
                # the outer try and killed report-data (rc=2) on an
                # OPTIONAL dynamic-test bridge (the HTML deliverable's
                # live data source). Degrade to no bridge, never die; the
                # dt enrichment block below simply does not fire.
                try:
                    dt_data = read_json(dt_path)
                    if not isinstance(dt_data, dict):
                        dt_data = None
                        dt_bridge_errors.append(
                            "dynamic_test_results.json is not a JSON object: "
                            "the dynamic-test bridge was dropped")
                    else:
                        # fa17 TRUST BOUNDARY: dynamic_test_results.json is a
                        # separate model-supplied schema; normalize its
                        # `results` to dicts-only so the loop below is safe.
                        normalize_results(dt_data)
                except Exception as e:
                    print(f"WARNING: could not read {dt_path}: {e}",
                          file=sys.stderr)
                    dt_data = None
                    dt_bridge_errors.append(
                        f"dynamic_test_results.json unreadable: {e}"[:300])
                try:
                    po_data = read_json(po_path)
                    if not isinstance(po_data, dict):
                        po_data = None
                        dt_bridge_errors.append(
                            "pipeline_output.json is not a JSON object: "
                            "the dynamic-test bridge was dropped")
                    elif "findings" in po_data:
                        # fa18 TRUST BOUNDARY: normalize model `findings`
                        # from pipeline_output.json to dicts-only at load
                        # (presence-guarded) so the `finding.get("id")`
                        # mapping loop below is safe.
                        normalize_results(po_data, "findings")
                except Exception as e:
                    print(f"WARNING: could not read {po_path}: {e}",
                          file=sys.stderr)
                    po_data = None
                    dt_bridge_errors.append(
                        f"pipeline_output.json unreadable: {e}"[:300])
                if dt_data and po_data:
                    # Map VULN-ID → route_key from pipeline_output
                    vuln_id_to_route = {}
                    for finding in po_data.get("findings", []):
                        fid = finding.get("id")
                        loc = finding.get("location", {})
                        route = (
                            f"{loc.get('file', '')}:{loc.get('function', '')}"
                            if loc.get("file") else loc.get("function", "")
                        )
                        if fid and route:
                            vuln_id_to_route[fid] = route

                    # Map route_key → dynamic test result
                    for dr in dt_data.get("results", []):
                        fid = dr.get("finding_id")
                        route = vuln_id_to_route.get(fid)
                        if route:
                            dt_by_route_key[route] = dr

                    print(f"[Report] Loaded {len(dt_by_route_key)} dynamic test results", file=sys.stderr)

            # --- Prepare findings ---
            units_by_id = {u["id"]: u for u in dataset.get("units", [])}
            # #745: the scan's row keys — a delegation-dismissed SAFE row's
            # named callees are checked against THIS set so the evaporation
            # case (a pruned or absent sink-owner: no result row anywhere)
            # is surfaced on the row instead of lost in the reasoning prose.
            _scan_route_keys = {
                str(r.get("route_key", ""))
                for r in experiment.get("results", [])
                if isinstance(r, dict)
            }

            verdict_order = list(FINDING_VERDICT_ORDER)
            verdict_colors = {
                "vulnerable": "#dc3545",
                "bypassable": "#fd7e14",
                "inconclusive": "#6c757d",
                "protected": "#28a745",
                "safe": "#20c997",
            }
            verdict_priority = {v: i for i, v in enumerate(verdict_order)}
            dt_status_order = ["CONFIRMED", "INCONCLUSIVE", "ERROR", "", "BLOCKED", "NOT_REPRODUCED"]
            dt_status_priority = {s: i for i, s in enumerate(dt_status_order)}

            verdict_counts = {}
            file_verdicts = {}
            findings = []

            # FAM-ROBUST (fa16): `results` is model-supplied; a non-Anthropic
            # model can emit a bare string/number where a result dict is
            # expected. Drop non-dict elements at loop entry so every `.get()`
            # below is safe (mirrors the fa15 guard in core/reporter.py).
            for result in [r for r in experiment.get("results", []) if isinstance(r, dict)]:
                route_key = result.get("route_key", "")
                # Fall back to the raw ``verdict`` field when ``finding`` is
                # absent, else finding-less vulnerable results are dropped from
                # the count. Mirrors the canonical read in reporter.py.
                verdict = str(result.get("finding") or result.get("verdict", "")).lower()
                # #623: the legacy INSUFFICIENT_CONTEXT value is inconclusive's
                # legacy synonym at every display aggregate — folding the read
                # keeps THIS display self-consistent (grouping, chart, counts,
                # actionable all agree, matching the metrics fold); the row's
                # stored values keep the legacy verdict for provenance.
                verdict = fold_legacy_finding(verdict)
                from core.analysis_core import split_unit_id
                file_path, _fn = split_unit_id(route_key)
                unit = units_by_id.get(route_key, {})
                verification = result.get("verification") or {}

                # Justification: prefer stage2, fallback to stage1
                justification = verification.get("explanation", "")
                if not justification:
                    justification = result.get("reasoning", "")
                justification = justification[:300]

                # Downgrade unverified findings to inconclusive
                if justification.strip() == "Max iterations reached":
                    verdict = "inconclusive"

                # #215: computed from the DISPLAYED verdict (the downgrade
                # above must strip severity too — an inconclusive row with a
                # CRITICAL badge, ranked critical in Code Scanning, is the
                # exact non-finding leak the finding-only gate exists for).
                _sev = _severity_for_result(result, verdict)
                _sev_src = _severity_source_for_result(result, verdict)

                verdict_counts[verdict] = verdict_counts.get(verdict, 0) + 1

                # Track worst verdict per file
                if file_path not in file_verdicts:
                    file_verdicts[file_path] = verdict
                elif verdict_priority.get(verdict, 3) < verdict_priority.get(file_verdicts[file_path], 3):
                    file_verdicts[file_path] = verdict

                func_name = split_unit_id(route_key)[1]

                # Dynamic test result for this finding
                dt_result = dt_by_route_key.get(route_key)
                dt_status = ""
                dt_details = ""
                if dt_result:
                    dt_status = dt_result.get("status", "")
                    dt_details = dt_result.get("details", "")

                # #745: the delegation-dismissed SAFE row's followable edge.
                # The analysis scope is function-local by construction
                # ("ANALYZE THIS FUNCTION ONLY"), so a SAFE row whose
                # dangerous operation lives elsewhere names its edge units
                # HERE — the dataset's call edges in BOTH directions (the
                # corpus's delegations go UP: the risk at the callers; and
                # DOWN: the danger in a callee), the same ids the result rows
                # key on — instead of losing the edge in the reasoning prose;
                # and a named edge unit with no result row (pruned by the
                # reachability filter or never analyzed) is surfaced as
                # rowless, so the evaporation case is distinguishable from
                # an examined-and-safe one.
                _deferred = _deferred_edges(unit)
                findings.append({
                    "verdict": verdict,
                    "verdict_color": verdict_colors.get(verdict, "#6c757d"),
                    "file": file_path,
                    "function": func_name,
                    "attack_vector": result.get("attack_vector", "") or "",
                    "analysis": justification,
                    # #215: a rankable severity on every finding — the
                    # stamped/model value, else the reporter's conservative
                    # derivation, so the HTML/SARIF surfaces rank old scans
                    # too. The sort below stays VERDICT-primary (epistemic
                    # status); severity is display/filter metadata.
                    "severity": _sev,
                    "severity_source": _sev_src,
                    "dynamic_test_status": dt_status,
                    "dynamic_test_details": dt_details,
                    "start_line": _unit_start_line(unit),
                    "number": 0,  # assigned after sort
                    **({"scope": "function_local",
                        "deferred_to": _deferred,
                        "deferred_rowless": [
                            c for c in _deferred if c not in _scan_route_keys]}
                       if verdict == "safe" else {}),
                })

            # Sort by verdict priority, then by dynamic test status within each group
            findings.sort(key=lambda f: (
                verdict_priority.get(f["verdict"], 3),
                dt_status_priority.get(f["dynamic_test_status"], 3),
            ))
            for i, f in enumerate(findings, 1):
                f["number"] = i

            # --- Group findings by verdict, sub-grouped by dynamic test outcome ---
            dt_subgroup_defs = [
                ("Confirmed", lambda s: s == "CONFIRMED"),
                ("Not reproduced", lambda s: s in ("NOT_REPRODUCED", "BLOCKED")),
                ("Test error", lambda s: s == "ERROR"),
                ("Not tested", lambda s: s in ("", "INCONCLUSIVE")),
            ]

            findings_by_verdict = []
            # #679: the assembly + the message live in the testable helper
            # #679 (the T1 round): the visible-not-classified group carries
            # BOTH the canonical error rows and the off-enum spellings —
            # the wording distinguishes them (the html_report.py convention).
            _error_group = ([f for f in findings if f.get("verdict") == "error"]
                            + _unrecognized_verdict_rows(findings, verdict_order))
            if _error_group:
                findings_by_verdict.append({
                    "verdict": "error",
                    "verdict_color": "#6c42f5",
                    "count": len(_error_group),
                    "open_by_default": True,
                    "findings": _error_group,
                    "subgroups": [],
                    "has_subgroups": False,
                })
            for v in verdict_order:
                group = [f for f in findings if f["verdict"] == v]
                if not group:
                    continue

                subgroups = []
                for label, predicate in dt_subgroup_defs:
                    sg_findings = [f for f in group if predicate(f.get("dynamic_test_status", ""))]
                    if sg_findings:
                        subgroups.append({"label": label, "findings": sg_findings})

                findings_by_verdict.append({
                    "verdict": v,
                    "verdict_color": verdict_colors[v],
                    "count": len(group),
                    "open_by_default": v in ("vulnerable", "bypassable"),
                    "findings": group,
                    "subgroups": subgroups,
                    "has_subgroups": len(subgroups) > 1,
                })

            # --- Chart data ---
            unit_chart = {
                "labels": [v for v in verdict_order if v in verdict_counts],
                "data": [verdict_counts.get(v, 0) for v in verdict_order if v in verdict_counts],
                "colors": [verdict_colors[v] for v in verdict_order if v in verdict_counts],
            }

            file_verdict_counts = {}
            for v in file_verdicts.values():
                file_verdict_counts[v] = file_verdict_counts.get(v, 0) + 1

            file_chart = {
                "labels": [v for v in verdict_order if v in file_verdict_counts],
                "data": [file_verdict_counts.get(v, 0) for v in verdict_order if v in file_verdict_counts],
                "colors": [verdict_colors[v] for v in verdict_order if v in file_verdict_counts],
            }

            # --- Stats ---
            total_units = len(experiment.get("results", []))
            total_files = len(file_verdicts)

            stats = {
                "total_units": total_units,
                "total_files": total_files,
                "vulnerable": verdict_counts.get("vulnerable", 0),
                "bypassable": verdict_counts.get("bypassable", 0),
                "secure": verdict_counts.get("protected", 0) + verdict_counts.get("safe", 0),
            }

            # --- Remediation guidance (LLM call) ---
            actionable = [f for f in findings if f["verdict"] in ("vulnerable", "bypassable", "inconclusive")]

            _msg = _remediation_for_unrecognized(actionable, _error_group)
            if _msg is not None:
                remediation_html = _msg
            else:
                # attack_vector and analysis are untrusted Stage-1/2 LLM output.
                # Interpolated raw they could inject prompt instructions (or a
                # fake `### Finding` header) into the remediation prompt. Fence
                # each with a length-adaptive run so it stays inert data. (The
                # remediation_html sink is also an XSS vector — HTML-escaping at
                # the sink is a separate, deferred hardening; this closes the
                # prompt-injection half.)
                from prompts._fence import (Untrusted, collapse_inline,
                                             fence_block)
                findings_text = ""
                for f in actionable:
                    # #709: the complete blocks from the single home — the
                    # untrusted fields are never interpolated raw here
                    _av = f['attack_vector'] or 'Not specified'
                    _an = f['analysis'][:500]
                    _av_block = fence_block(Untrusted(_av))
                    _an_block = fence_block(Untrusted(_an))
                    # file/function derive from the (poisonable) route_key; collapse
                    # newlines so they can't forge a `### Finding` header line.
                    _file = collapse_inline(Untrusted(f['file']))
                    _func = collapse_inline(Untrusted(f['function']))
                    findings_text += f"""
### Finding #{f['number']}: {_file}:{_func}
- **Verdict**: {f['verdict']}
- **Attack Vector**:
{_av_block}
- **Analysis**:
{_an_block}
"""
                prompt = f"""Analyze these security findings and provide:

1. **Executive Summary**: A brief overview of the security posture (2-3 sentences)

2. **Prioritized Action Items**: Group remediation steps by priority: Critical Priority, High Priority, Medium Priority.
   For each item:
   - What to fix
   - Why it's important
   - How to fix it (concrete steps)
   When referencing findings, use their exact numbers with # prefix (e.g. #4, #12, #13, #14).
   Do NOT invent specific timeframes like "fix within 72 hours" — use only the priority labels above.

3. **Quick Wins**: Any simple fixes that would immediately improve security

Format your response as HTML (use <h3>, <p>, <ul>, <li>, <strong> tags). Do not include ```html markers.

## Findings to Analyze:
{findings_text}
"""
                print("[Report] Generating remediation guidance (LLM)...", file=sys.stderr)
                # The remediation-guidance call rides the report phase
                # so a single ``--llm-config`` flips it together with
                # the summary/disclosure generation in report/generator.py.
                cf = load_config_file()
                registry = build_phase_registry(
                    cf, resolve_llm_config(cf, getattr(args, "llm_config", None))
                )
                tracker = get_global_tracker()
                remediation_html = simple_text(
                    registry.get("report"),
                    prompt,
                    max_tokens=4096,
                    tracker=tracker,
                )

                # Post-process: linkify finding references like #4, #12-#14.
                # #876: bounded by the report's real finding numbers — the
                # authoritative `id="finding-N"` set the templates render —
                # so a non-finding `#N` is never dressed as a live link.
                remediation_html = _linkify_finding_refs(
                    remediation_html, [f["number"] for f in findings])

            # --- Step reports ---
            # #305: the projection previously copied five display fields and
            # dropped `errors`/`error_count`/skip reasons — the degradation
            # data the SARIF invocations block (and any honest CI gate)
            # needs. Thread them now (the #285 vocabulary).
            _all_steps = _load_step_reports(results_dir)
            _skip_reasons = {}
            _excluded_langs: list[str] = []
            for sr in _all_steps:
                if sr.get("step") == "scan":
                    _summary = sr.get("summary", {})
                    _skip_reasons = _summary.get("steps_skipped_reasons", {}) or {}
                    _excluded_langs = _excluded_languages_for_report(_summary)
                    break
            step_reports_data = _step_report_rows(_all_steps, _skip_reasons)

            # Sort by timestamp
            step_reports_data.sort(key=lambda s: s.get("timestamp", ""))

            # #888 F1: a dt-bridge read/shape failure marks the dynamic-test
            # row (present-only; applied AFTER the sort so a synthesised row
            # lands last instead of sorting first on its empty timestamp).
            _mark_dt_bridge_failure(step_reports_data, dt_bridge_errors)

            # --- Category descriptions (static) ---
            categories = [
                {"verdict": "vulnerable", "color": "#dc3545", "description": "Code contains an exploitable security vulnerability with no effective protection. Immediate remediation required."},
                {"verdict": "bypassable", "color": "#fd7e14", "description": "Security controls exist but can be circumvented under certain conditions. Review and strengthen protections."},
                {"verdict": "inconclusive", "color": "#6c757d", "description": "Security posture could not be determined. Manual review recommended to assess risk."},
                {"verdict": "protected", "color": "#28a745", "description": "Code handles potentially dangerous operations but has effective security controls in place."},
                {"verdict": "safe", "color": "#20c997", "description": "Code does not involve security-sensitive operations or poses no security risk."},
            ]

            from datetime import datetime

            # --- Repo info from pipeline_output.json ---
            repo_name = ""
            commit_sha = ""
            language = ""
            repo_url = ""
            diff_block = None
            if os.path.exists(po_path):
                try:
                    po = read_json(po_path)
                except Exception as e:
                    # #714 (#257's pattern): a bad-encoding
                    # pipeline_output.json killed report-data (the HTML
                    # deliverable's live data source) on an optional
                    # repo-info block — degrade to the empty defaults
                    print(f"WARNING: could not read {po_path}: {e}",
                          file=sys.stderr)
                    po = None
                # the shape guard (B1's class): a non-dict po degrades to
                # the empty defaults too, never an AttributeError
                if isinstance(po, dict):
                    repo_info = po.get("repository", {})
                    repo_name = repo_info.get("name", "")
                    commit_sha = repo_info.get("commit_sha", "")
                    language = repo_info.get("language", "")
                    repo_url = repo_info.get("url", "")
                    # Pass through the diff block when this scan ran in
                    # incremental mode; the Go renderer surfaces base..head
                    # in the report header.
                    raw_diff = po.get("diff")
                    if isinstance(raw_diff, dict) and raw_diff.get("mode") == "incremental":
                        diff_block = {
                            "mode": raw_diff.get("mode"),
                            "base_sha": raw_diff.get("base_sha", ""),
                            "head_sha": raw_diff.get("head_sha", ""),
                            "scope": raw_diff.get("scope", ""),
                            "units_in_diff": raw_diff.get("units_in_diff", 0) or 0,
                            "units_total_parsed": raw_diff.get("units_total_parsed", 0) or 0,
                            "changed_files": raw_diff.get("changed_files", 0) or 0,
                            "pr_number": raw_diff.get("pr_number") or 0,
                        }

            # --- Totals from step reports ---
            total_duration_seconds = 0.0
            total_cost_usd = 0.0
            for sr in _load_step_reports(results_dir):
                total_duration_seconds += sr.get("duration_seconds", 0)
                total_cost_usd += sr.get("cost_usd", 0)

            report_data = {
                "title": "Security Analysis Report",
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "repo_name": repo_name,
                "commit_sha": commit_sha,
                "language": language,
                "repo_url": repo_url,
                "total_duration_seconds": total_duration_seconds,
                "total_cost_usd": total_cost_usd,
                "stats": stats,
                "unit_chart": unit_chart,
                "file_chart": file_chart,
                "remediation_html": remediation_html,
                "findings": findings,
                "findings_by_verdict": findings_by_verdict,
                "step_reports": step_reports_data,
                # #305: excluded languages reach the Go consumer so the SARIF
                # notifications can carry them.
                "excluded_languages": _excluded_langs,
                "categories": categories,
                "diff": diff_block,
            }

            ctx.summary = {"findings": len(findings), "actionable": len(actionable)}

        _output_json(success(report_data))
        return 0

    except Exception as e:
        _output_json(error(str(e)))
        return 2



def resolve_language_selection(args, counts: dict[str, int]):
    """Turn parsed CLI flags into a :class:`LanguageSelection`.

    Kept as a standalone function so the flag semantics are testable without
    running a scan, and so `scan` and `parse` cannot drift apart.

    `-l auto` (the default) means every detected language above the size
    threshold — not the dominant one (see ``_select_languages_for``). ``-l <lang>``
    narrows to a single language, ``--languages`` to a named subset, and
    ``--all-languages`` scans everything detected regardless of the threshold.

    Raises:
        ValueError: If an explicit `-l <lang>` is combined with a multi-language
            flag — one names a single language, the other names a set, and
            silently preferring either would surprise someone.
    """
    explicit = getattr(args, "language", "auto") not in (None, "auto")
    # `multi_language` was missing here while `_select_languages_for` did treat it
    # as a trigger, so `-l go --multi-language` silently dropped the multi flag and
    # then blamed the exclusion on `--languages`, which the user never passed.
    multi = (getattr(args, "languages", None)
             or getattr(args, "all_languages", False)
             or getattr(args, "multi_language", False))

    if explicit and multi:
        raise ValueError(
            "-l/--language is mutually exclusive with --languages/--all-languages/"
            f"--multi-language: got -l {args.language} alongside a multi-language "
            "flag. Use one or the other."
        )

    if explicit:
        include = [args.language]
    elif getattr(args, "languages", None):
        include = [p.strip() for p in args.languages.split(",") if p.strip()]
    else:
        include = None

    selection = select_languages(
        counts,
        include=include,
        all_languages=getattr(args, "all_languages", False),
        min_files=getattr(args, "min_language_files", DEFAULT_MIN_FILES),
        min_share=getattr(args, "min_language_share", DEFAULT_MIN_SHARE),
        # #308: the exclusion reason names the flag the user actually
        # typed — -l on the explicit path, --languages otherwise.
        deselected_reason=(
            "not requested via -l" if explicit
            else "not requested via --languages"),
    )
    # Report here rather than at each call site: this is the single point every
    # command funnels through, so a coverage gap cannot escape by way of a
    # caller that forgot to print it.
    report_exclusions(selection.excluded)
    return selection



def cmd_threat_model(args):
    """Generate or validate a repository's OPENANT.THREATMODEL.md."""
    from pathlib import Path

    from context.threat_model import (
        THREAT_MODEL_FILENAME,
        ThreatModelValidationError,
        load_threat_model,
    )
    from core.schemas import error, success

    repo = Path(args.repo)

    if args.validate_only:
        # CI-friendly: parse and validate a committed model, spend nothing.
        target = repo / THREAT_MODEL_FILENAME
        if not target.exists():
            _output_json(error(f"{THREAT_MODEL_FILENAME} not found in {repo}"))
            return 2
        try:
            context = load_threat_model(repo)
        except ThreatModelValidationError as exc:
            _output_json(error(str(exc)))
            return 2
        _output_json(success({
            "path": str(target),
            "application_type": context.application_type,
            "attacker_profiles": len(context.attacker_profiles or []),
            "valid": True,
        }))
        return 0

    from context.threat_model_agent import (
        ThreatModelGenerationError,
        generate_threat_model,
    )
    from utilities.llm import (
        build_phase_registry,
        load_config_file,
        probe_registry_or_raise,
        resolve_llm_config,
    )

    try:
        config = load_config_file()
        registry = build_phase_registry(
            config, resolve_llm_config(config, args.llm_config))
        probe_registry_or_raise(registry)
        # Reuses the app_context phase — adding a phase would break every
        # existing user config (see context/threat_model_agent.py).
        path = generate_threat_model(
            repo,
            registry.get("app_context"),
            force=args.force,
            output_path=Path(args.output_md) if args.output_md else None,
        )
    except ThreatModelGenerationError as exc:
        _output_json(error(str(exc)))
        return 2
    except Exception as exc:  # noqa: BLE001 - surface any provider error cleanly
        _output_json(error(str(exc)))
        return 2

    _output_json(success({"path": str(path)}))
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Construct the full CLI parser.

    Split out of ``main()`` so tests can introspect the parser — in
    particular to assert that ``--language`` choices stay in lock-step with
    ``config/languages.json`` rather than drifting as hardcoded literals.
    """
    parser = argparse.ArgumentParser(
        prog="openant",
        description="Two-stage SAST tool using Claude for vulnerability analysis",
    )
    parser.add_argument(
        "--version", action="version",
        version=f"%(prog)s {_get_version()}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # ---------------------------------------------------------------
    # scan — all-in-one
    # ---------------------------------------------------------------
    scan_p = subparsers.add_parser(
        "scan",
        help="Scan a repository (full pipeline: parse + enhance + detect + verify + report)",
    )
    scan_p.add_argument("repo", help="Path to repository")
    scan_p.add_argument("--output", "-o", help="Output directory (default: temp dir)")
    scan_p.add_argument(
        "--language", "-l",
        choices=["auto", *supported_languages()],
        default="auto",
        help="Language (default: auto-detect)",
    )
    scan_p.add_argument(
        "--languages",
        default=None,
        help=(
            "Comma-separated languages to parse, e.g. 'python,go'. Bypasses the "
            "detection thresholds. Mutually exclusive with an explicit -l <lang>."
        ),
    )
    scan_p.add_argument(
        "--all-languages",
        action="store_true",
        help="Parse every detected language, ignoring the size thresholds.",
    )
    scan_p.add_argument(
        "--multi-language",
        action="store_true",
        help=(
            "Scan every detected language that clears the size thresholds. "
            "Excluded languages are reported as an explicit coverage gap."
        ),
    )
    scan_p.add_argument(
        "--min-language-files",
        type=int,
        default=DEFAULT_MIN_FILES,
        help=f"Minimum source files for a language to be scanned (default: {DEFAULT_MIN_FILES}).",
    )
    scan_p.add_argument(
        "--min-language-share",
        type=float,
        default=DEFAULT_MIN_SHARE,
        help=f"Minimum share of source files for a language (default: {DEFAULT_MIN_SHARE}).",
    )
    scan_p.add_argument(
        "--strict-languages",
        action="store_true",
        help="Abort the run if any selected language fails to parse (default: continue degraded).",
    )
    scan_p.add_argument(
        "--level",
        choices=["all", "reachable", "codeql", "exploitable"],
        default="reachable",
        help="Processing level (default: reachable)",
    )
    scan_p.add_argument("--verify", action="store_true", help="Enable Stage 2 attacker simulation")
    scan_p.add_argument("--no-context", action="store_true", help="Skip application context generation")
    scan_p.add_argument("--no-enhance", action="store_true", help="Skip context enhancement step")
    scan_p.add_argument(
        "--enhance-mode",
        choices=["agentic", "single-shot"],
        default="agentic",
        help="Enhancement mode (default: agentic — thorough but more expensive)",
    )
    scan_p.add_argument("--no-report", action="store_true", help="Skip report generation")
    scan_p.add_argument("--dynamic-test", action="store_true",
                        help="Enable Docker-isolated dynamic testing (off by default)")
    scan_p.add_argument("--no-skip-tests", action="store_true", help="Include test files in parsing (default: tests are skipped)")
    scan_p.add_argument("--library-mode", action="store_true",
                        help="Seed the exported public API as entry points (for libraries with no main/route/CLI entry point)")
    scan_p.add_argument("--limit", type=int, help="Max units to analyze and enhance (the LLM reachability pass still reviews the full codebase)")
    scan_p.add_argument(
        "--llm-config",
        default=None,
        help=(
            "Name of the llm-config in ~/.config/openant/config.json. "
            "Defaults to the file's default_llm (or the built-in "
            "`openant-default` when no config file exists). See "
            "docs/features/llm-providers/HOW_TO_ADD_AN_ADAPTER.md."
        ),
    )
    scan_p.add_argument("--workers", type=int, default=8,
                        help="Number of parallel workers for LLM steps (default: 8)")
    scan_p.add_argument("--repo-name", help="Repository name (org/repo)")
    scan_p.add_argument("--repo-url", help="Repository URL")
    scan_p.add_argument("--commit-sha", help="Commit SHA")
    scan_p.add_argument("--backoff", type=int, default=30,
                        help="Seconds to wait when rate-limited (default: 30)")
    scan_p.add_argument("--diff-manifest", help="Path to diff_manifest.json for incremental scanning")
    scan_p.add_argument(
        "--llm-reachability",
        action="store_true",
        dest="llm_reachability",
        help="Enable the LLM reachability review stage (Opus). "
             "Surfaces entry points and external-input sites the structural "
             "pass would miss by reviewing the full codebase before the "
             "reachability filter is applied. Off by default — enabling "
             "this incurs cost proportional to total repo size, not the "
             "filtered unit count (~one Opus call per 25 units across the "
             "whole codebase).",
    )
    scan_p.add_argument(
        "--llm-reachability-max-code-bytes",
        type=int,
        default=1500,
        dest="llm_reachability_max_code_bytes",
        help="Max code bytes per unit sent to the LLM reachability stage "
             "(default: 1500). Higher values (e.g. 4096, 8192) catch "
             "entry-point indicators past byte 1500 in long handlers / "
             "generated code, at proportional Opus cost increase. Only "
             "meaningful with --llm-reachability.",
    )
    scan_p.set_defaults(func=cmd_scan)

    # ---------------------------------------------------------------
    # parse — repository parsing only
    # ---------------------------------------------------------------
    parse_p = subparsers.add_parser("parse", help="Parse a repository into a dataset")
    parse_p.add_argument("repo", help="Path to repository")
    parse_p.add_argument("--output", "-o", help="Output directory (default: temp dir)")
    parse_p.add_argument(
        "--language", "-l",
        choices=["auto", *supported_languages()],
        default="auto",
        help="Language (default: auto-detect)",
    )
    parse_p.add_argument(
        "--languages",
        default=None,
        help=(
            "Comma-separated languages to parse, e.g. 'python,go'. Bypasses the "
            "detection thresholds. Mutually exclusive with an explicit -l <lang>."
        ),
    )
    parse_p.add_argument(
        "--all-languages",
        action="store_true",
        help="Parse every detected language, ignoring the size thresholds.",
    )
    parse_p.add_argument(
        "--multi-language",
        action="store_true",
        help=(
            "Scan every detected language that clears the size thresholds. "
            "Excluded languages are reported as an explicit coverage gap."
        ),
    )
    parse_p.add_argument(
        "--min-language-files",
        type=int,
        default=DEFAULT_MIN_FILES,
        help=f"Minimum source files for a language to be scanned (default: {DEFAULT_MIN_FILES}).",
    )
    parse_p.add_argument(
        "--min-language-share",
        type=float,
        default=DEFAULT_MIN_SHARE,
        help=f"Minimum share of source files for a language (default: {DEFAULT_MIN_SHARE}).",
    )
    parse_p.add_argument(
        "--strict-languages",
        action="store_true",
        help="Abort the run if any selected language fails to parse (default: continue degraded).",
    )
    parse_p.add_argument(
        "--level",
        choices=["all", "reachable", "codeql", "exploitable"],
        default="reachable",
        help="Processing level (default: reachable)",
    )
    parse_p.add_argument("--no-skip-tests", action="store_true", help="Include test files in parsing (default: tests are skipped)")
    parse_p.add_argument("--library-mode", action="store_true",
                         help="Seed the exported public API as entry points (for libraries with no main/route/CLI entry point)")
    parse_p.add_argument("--name", help="Dataset name (default: derived from repo path)")
    parse_p.add_argument("--diff-manifest", help="Path to diff_manifest.json; tags units with diff_selected")
    parse_p.add_argument("--fresh", action="store_true",
                         help="Delete existing dataset.json and reparse from scratch (default: reuse existing units; other artifacts preserved)")
    parse_p.set_defaults(func=cmd_parse)

    # ---------------------------------------------------------------
    # generate-context — generate application security context
    # ---------------------------------------------------------------
    gc_p = subparsers.add_parser(
        "generate-context",
        help="Generate application security context for a repository",
    )
    gc_p.add_argument("repo", help="Path to repository")
    gc_p.add_argument("--output", "-o",
                       help="Output path (default: ./application_context.json in the "
                            "current directory — never written into the scanned repo)")
    gc_p.add_argument("--force", action="store_true",
                       help="Force regeneration, ignoring OPENANT.md override files")
    gc_p.add_argument("--show-prompt", action="store_true",
                       help="Include formatted prompt text in output")
    gc_p.add_argument(
        "--llm-config",
        default=None,
        help=(
            "Name of the llm-config in ~/.config/openant/config.json. "
            "Defaults to the file's default_llm."
        ),
    )
    gc_p.set_defaults(func=cmd_generate_context)

    # ---------------------------------------------------------------
    # enhance — add security context to a dataset
    # ---------------------------------------------------------------
    enhance_p = subparsers.add_parser("enhance", help="Enhance a dataset with security context")
    enhance_p.add_argument("dataset", help="Path to dataset JSON from parse step")
    enhance_p.add_argument("--analyzer-output", help="Path to analyzer_output.json (required for agentic mode)")
    enhance_p.add_argument("--repo-path", help="Path to the repository (required for agentic mode)")
    enhance_p.add_argument("--output", "-o", help="Output path for enhanced dataset (default: {input}_enhanced.json)")
    enhance_p.add_argument("--checkpoint", help="Path to save/resume checkpoint (agentic mode)")
    enhance_p.add_argument("--limit", type=int, help="Max units to enhance")
    enhance_p.add_argument(
        "--mode",
        choices=["agentic", "single-shot"],
        default="agentic",
        help="Enhancement mode (default: agentic — thorough but more expensive)",
    )
    enhance_p.add_argument("--workers", type=int, default=8,
                           help="Number of parallel workers for LLM calls (default: 8)")
    enhance_p.add_argument("--backoff", type=int, default=30,
                           help="Seconds to wait when rate-limited (default: 30)")
    enhance_p.add_argument(
        "--llm-config",
        default=None,
        help=(
            "Name of the llm-config in ~/.config/openant/config.json. "
            "Defaults to the file's default_llm (or the built-in "
            "`openant-default` when no config file exists)."
        ),
    )
    enhance_p.set_defaults(func=cmd_enhance)

    # ---------------------------------------------------------------
    # analyze — run analysis on existing dataset
    # ---------------------------------------------------------------
    analyze_p = subparsers.add_parser("analyze", help="Run vulnerability analysis on a dataset")
    analyze_p.add_argument("dataset", help="Path to dataset JSON")
    analyze_p.add_argument("--output", "-o", help="Output directory (default: temp dir)")
    analyze_p.add_argument("--verify", action="store_true", help="Enable Stage 2 attacker simulation")
    analyze_p.add_argument("--analyzer-output", help="Path to analyzer_output.json (for Stage 2)")
    analyze_p.add_argument("--app-context", help="Path to application_context.json")
    analyze_p.add_argument("--limit", type=int, help="Max units to analyze")
    analyze_p.add_argument("--repo-path", help="Path to the repository (for context correction)")
    exploit_group = analyze_p.add_mutually_exclusive_group()
    exploit_group.add_argument("--exploitable-all", action="store_true",
                               help="Analyze units classified as exploitable or vulnerable_internal (safer, compensates for parser gaps)")
    exploit_group.add_argument("--exploitable-only", action="store_true",
                               help="Analyze only units classified as exploitable (strict, use after parser entry point fixes)")
    analyze_p.add_argument(
        "--llm-config",
        default=None,
        help=(
            "Name of the llm-config in ~/.config/openant/config.json. "
            "Defaults to the file's default_llm (or the built-in "
            "`openant-default` when no config file exists)."
        ),
    )
    analyze_p.add_argument("--workers", type=int, default=8,
                           help="Number of parallel workers for LLM calls (default: 8)")
    analyze_p.add_argument("--checkpoint", help="Path to checkpoint directory for save/resume")
    analyze_p.add_argument("--backoff", type=int, default=30,
                           help="Seconds to wait when rate-limited (default: 30)")
    analyze_p.set_defaults(func=cmd_analyze)

    # ---------------------------------------------------------------
    # verify — Stage 2 attacker simulation (standalone)
    # ---------------------------------------------------------------
    verify_p = subparsers.add_parser("verify", help="Run Stage 2 verification on analysis results")
    verify_p.add_argument("results", help="Path to results.json from analyze step")
    verify_p.add_argument("--analyzer-output", required=True, help="Path to analyzer_output.json")
    verify_p.add_argument("--app-context", help="Path to application_context.json")
    verify_p.add_argument("--repo-path", help="Path to the repository")
    verify_p.add_argument("--output", "-o", help="Output directory (default: temp dir)")
    verify_p.add_argument("--workers", type=int, default=8,
                          help="Number of parallel workers for LLM calls (default: 8)")
    verify_p.add_argument("--checkpoint", help="Path to checkpoint directory for save/resume")
    verify_p.add_argument("--backoff", type=int, default=30,
                          help="Seconds to wait when rate-limited (default: 30)")
    verify_p.add_argument(
        "--llm-config",
        default=None,
        help=(
            "Name of the llm-config in ~/.config/openant/config.json. "
            "Defaults to the file's default_llm (or the built-in "
            "`openant-default` when no config file exists)."
        ),
    )
    verify_p.set_defaults(func=cmd_verify)

    # ---------------------------------------------------------------
    # build-output — assemble pipeline_output.json
    # ---------------------------------------------------------------
    bo_p = subparsers.add_parser("build-output", help="Build pipeline_output.json from results")
    bo_p.add_argument("results", help="Path to results.json or results_verified.json")
    bo_p.add_argument("--output", "-o", required=True, help="Output path for pipeline_output.json")
    bo_p.add_argument("--repo-name", help="Repository name (e.g. owner/repo)")
    bo_p.add_argument("--repo-url", help="Repository URL")
    bo_p.add_argument("--language", help="Primary language")
    bo_p.add_argument("--commit-sha", help="Commit SHA")
    bo_p.add_argument("--app-type", help="Application type (default: unknown — no fabricated assumption)")
    bo_p.add_argument("--processing-level", help="Processing level used")
    bo_p.set_defaults(func=cmd_build_output)

    # ---------------------------------------------------------------
    # dynamic-test — Docker-isolated exploit testing
    # ---------------------------------------------------------------
    dt_p = subparsers.add_parser("dynamic-test", help="Run dynamic exploit testing (requires Docker)")
    dt_p.add_argument("pipeline_output", help="Path to pipeline_output.json")
    dt_p.add_argument("--output", "-o", help="Output directory (default: temp dir)")
    dt_p.add_argument("--repo-path", help="Path to the repository root (for pre-staging source files into Docker build context)")
    dt_p.add_argument("--max-retries", type=int, default=3,
                      help="Max retries per finding on error (default: 3)")
    dt_p.add_argument(
        "--llm-config",
        default=None,
        help=(
            "Name of the llm-config in ~/.config/openant/config.json. "
            "Defaults to the file's default_llm (or the built-in "
            "`openant-default` when no config file exists)."
        ),
    )
    dt_p.set_defaults(func=cmd_dynamic_test)

    # ---------------------------------------------------------------
    # patch — generate and evaluate a candidate remediation for a finding
    # ---------------------------------------------------------------
    patch_p = subparsers.add_parser(
        "patch", help="Generate and evaluate a candidate remediation for a finding or a known CVE"
    )
    patch_p.add_argument(
        "pipeline_output", nargs="?", default=None,
        help="Path to pipeline_output.json (required unless --cve is given)",
    )
    patch_p.add_argument(
        "--finding-id", help="ID of the finding to remediate (mutually exclusive with --cve)"
    )
    patch_p.add_argument(
        "--cve", help="CVE identifier to fetch from NVD and remediate (mutually exclusive with --finding-id)"
    )
    patch_p.add_argument(
        "--repo-root", help="Path to the target repository root (required when using --cve)"
    )
    patch_p.add_argument("--output", "-o", help="Output directory (default: temp dir)")
    patch_p.add_argument(
        "--context-budget-policy",
        choices=["ask", "always", "never"],
        default=None,
        help=(
            "DEPRECATED, accepted for compatibility only: no longer controls "
            "whether repository evidence reaches an LLM call. That is now "
            "always bounded by the active model's real technical context "
            "capacity (see the Fix B release notes), never by an arbitrary "
            "'budget window' count. Passing this has no further effect "
            "beyond a one-time deprecation notice."
        ),
    )
    patch_p.add_argument(
        "--max-context-budget-windows",
        type=_positive_int,
        default=None,
        help=(
            "DEPRECATED, accepted for compatibility only: no longer caps "
            "anything -- see --context-budget-policy's own help text. "
            "Passing this has no further effect beyond a one-time "
            "deprecation notice."
        ),
    )
    patch_p.add_argument(
        "--compare-existing-tests",
        action="store_true",
        help=(
            "Opt-in, off by default: after the candidate patch settles, "
            "discover how this repository prepares/runs its existing "
            "tests and run that same test plan once against an isolated, "
            "unpatched copy and once against an isolated, patched copy, "
            "then report which tests newly fail after the patch (a "
            "factual delta -- OpenAnt does not judge whether that change "
            "is intended). This builds an isolated Docker test "
            "environment and may download the repository's own "
            "dependencies as part of that (Docker required -- never "
            "falls back to running tests on the host). Supported "
            "runtimes only (currently Python, Node, Go); anything else "
            "reports Not Verified. Adds a new, observability-only Trust "
            "Signal and report section -- does not change the "
            "Recommendation."
        ),
    )
    patch_p.add_argument(
        "--verbose",
        action="store_true",
        help=(
            "Show detailed progress: the repository parser's full "
            "Phase 1-4 report, per-stage diagnostic telemetry (hunk "
            "repair, relocation, applicability retries, evidence "
            "acquisition rounds, etc.), and any fatal error's full "
            "traceback. Default output is a concise, structured summary; "
            "this adds the underlying detail without changing anything "
            "that gets decided."
        ),
    )
    patch_p.add_argument(
        "--quiet",
        action="store_true",
        help=(
            "Suppress this run's human-readable progress narration on "
            "stderr entirely (the JSON envelope on stdout is unaffected). "
            "Set automatically by the Go CLI when its own --quiet or "
            "--json flag is used; can also be passed directly here."
        ),
    )
    patch_p.set_defaults(func=cmd_patch)

    # ---------------------------------------------------------------
    # report — generate reports from results
    # ---------------------------------------------------------------
    report_p = subparsers.add_parser("report", help="Generate reports from analysis results")
    report_p.add_argument("results", help="Path to results JSON or pipeline_output.json")
    report_p.add_argument(
        "--format", "-f",
        choices=["html", "csv", "summary", "disclosure"],
        default="disclosure",
        help="Report format (default: disclosure)",
    )
    report_p.add_argument("--dataset", help="Path to dataset JSON (required for html/csv)")
    report_p.add_argument("--pipeline-output", help="Path to pipeline_output.json (for summary/disclosure; auto-built if absent)")
    report_p.add_argument("--repo-name", help="Repository name (used when auto-building pipeline_output)")
    report_p.add_argument("--output", "-o", help="Output path (default: derived from results path and format)")
    report_p.add_argument(
        "--llm-config",
        default=None,
        help=(
            "Name of the llm-config in ~/.config/openant/config.json. "
            "Defaults to the file's default_llm (or the built-in "
            "`openant-default` when no config file exists). Used by "
            "the summary and disclosure formats; ignored for csv/html."
        ),
    )
    report_p.set_defaults(func=cmd_report)

    # ---------------------------------------------------------------
    # report-data — internal: prepare pre-computed report data as JSON
    # ---------------------------------------------------------------
    rd_p = subparsers.add_parser("report-data", help="(internal) Prepare report data for Go renderer")
    rd_p.add_argument("results", help="Path to results/experiment JSON")
    rd_p.add_argument("--dataset", required=True, help="Path to dataset JSON")
    rd_p.add_argument(
        "--llm-config",
        default=None,
        help=(
            "Name of the llm-config in ~/.config/openant/config.json. "
            "Defaults to the file's default_llm (or the built-in "
            "`openant-default` when no config file exists). Used by the "
            "HTML-report remediation guidance, which rides the report phase."
        ),
    )
    rd_p.set_defaults(func=cmd_report_data)

    # ---------------------------------------------------------------
    # checkpoint-status — internal: report checkpoint status for Go CLI
    # ---------------------------------------------------------------
    cs_p = subparsers.add_parser("checkpoint-status",
        help="(internal) Report checkpoint status for a directory")
    cs_p.add_argument("checkpoint_dir", help="Path to checkpoint directory")
    # ---------------------------------------------------------------
    # threat-model — generate or validate OPENANT.THREATMODEL.md
    # ---------------------------------------------------------------
    tm_p = subparsers.add_parser(
        "threat-model",
        help="Generate or validate a repository's OPENANT.THREATMODEL.md",
    )
    tm_p.add_argument("repo", help="Path to repository")
    tm_p.add_argument(
        "--force", action="store_true",
        help="Regenerate even if a threat model exists (backs it up first)",
    )
    tm_p.add_argument(
        "--validate-only", action="store_true",
        help="Validate an existing threat model and exit. Makes no LLM call.",
    )
    tm_p.add_argument("--output-md", help="Write here instead of the repo root")
    tm_p.add_argument(
        "--llm-config", default=None,
        help="Name of the llm-config in ~/.config/openant/config.json",
    )
    tm_p.set_defaults(func=cmd_threat_model)

    cs_p.set_defaults(func=cmd_checkpoint_status)

    return parser


def main():
    args = build_parser().parse_args()
    return args.func(args)


def _get_version() -> str:
    """Get version from package."""
    try:
        from openant import __version__
        return __version__
    except ImportError:
        return "0.1.0"


if __name__ == "__main__":
    sys.exit(main())
