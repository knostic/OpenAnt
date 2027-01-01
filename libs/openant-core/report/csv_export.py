#!/usr/bin/env python3
"""
Export OpenAnt experiment results to CSV format for analysis in spreadsheets.

Combines experiment results with dataset metadata to produce a comprehensive
CSV file suitable for filtering, sorting, and analysis in Excel or Google Sheets.

Output Columns:
    - file: Source file path
    - unit_id: Unique identifier (file:function)
    - unit_description: The LLM's analysis explanation (agentic
      classification_reasoning / single-shot reasoning)
    - unit_code: Complete source code
    - stage2_verdict: Final verdict after Stage 2 verification
    - stage2_justification: Stage 2 explanation
    - stage1_verdict: Initial Stage 1 detection verdict
    - stage1_justification: Stage 1 reasoning
    - stage1_confidence: The Stage-1 evidence-completeness rubric score (0.0-1.0, #736: 0.9+ = the full chain traced in the analyzed code; 0.7-0.89 = one named external assumption; 0.5-0.69 = plausible but partially untraced; 0.3-0.49 = a named suspicion; below 0.3 = a guess) — clamped to the range at parse; a non-numeric model value emits no score
    - agentic_classification: Pre-analysis security classification

Usage:
    python export_csv.py <experiment_json> <dataset_json> [output_csv]

Example:
    python export_csv.py experiment_flowise.json datasets/flowise/dataset.json results.csv
"""

import argparse
import csv
import sys
import os
from utilities.file_io import normalize_results, read_json
from core.scan_census import format_census_human

from core.verdict_taxonomy import (SEVERITIES as _SEVERITIES, SEVERITY_FINDING_VERDICTS,
                                  severity_display_verdict)


def _severity_source_for(result: dict) -> str:
    """The provenance matching _severity_for ("" when no severity)."""
    if _severity_for(result) == "":
        return ""
    src = result.get("severity_source")
    if result.get("severity") in _SEVERITIES and src == "model":
        return "model"
    return src if src in ("corrected", "derived") else "derived"


def _severity_for(result: dict) -> str:
    """#215: the severity for one CSV row — FINDING-ONLY (empty for
    non-findings, so severity=low does not return safe/ERROR units); a
    model value keeps; a derived value RE-DERIVES from the final verdict
    (Stage 2 reclassifies; a stale derived/corrected stamp must not
    outrank it). Gates on the SHARED displayed verdict (panel round-3):
    a "Max iterations reached" verification downgrades the row to
    inconclusive and strips its severity, matching report-data and the
    reporter — one row, one rank, every surface."""
    verdict = severity_display_verdict(result)
    if verdict not in SEVERITY_FINDING_VERDICTS:
        return ""
    sev = result.get("severity")
    src = result.get("severity_source")
    # ONLY a model value keeps its rank (corrected rides a possibly-
    # fabricated repair; derived went stale under Stage-2 reclassification).
    if sev in _SEVERITIES and src == "model":
        return sev
    return "high" if verdict == "vulnerable" else "medium"

# Characters that make a spreadsheet treat a cell as a formula on open (CSV / formula
# injection, CWE-1236 / OWASP). Cells written from scanned source or LLM text must be
# neutralized so opening the export in Excel / Google Sheets can't execute a payload.
_CSV_FORMULA_TRIGGERS = ("=", "+", "-", "@", "\t", "\r")


def _csv_safe(value):
    """Prefix a leading formula-trigger character with a single quote, neutralizing CSV
    formula injection. Non-string/None values become '' / their str form first."""
    s = "" if value is None else str(value)
    if s and s[0] in _CSV_FORMULA_TRIGGERS:
        return "'" + s
    return s


def _load_pipeline_output(experiment_path: str) -> dict | None:
    """Read pipeline_output.json next to the experiment file (the optional
    blocks the CSV prefixes its rows with). Returns None when absent or
    unreadable."""
    exp_dir = os.path.dirname(os.path.abspath(experiment_path))
    candidate = os.path.join(exp_dir, "pipeline_output.json")
    if not os.path.exists(candidate):
        return None
    try:
        data = read_json(candidate)
    except Exception as e:
        # #714 (#257's pattern, the report package's twin): a bad-encoding
        # or unreadable pipeline_output.json killed the WHOLE CSV export
        # (an optional banner block) via the child-process exit — the
        # export degrades to no diff block, never dies on it
        print(f"WARNING: could not read {candidate}: {e}", file=sys.stderr)
        return None
    return data if isinstance(data, dict) else None


def _load_diff_block(experiment_path: str) -> dict | None:
    """Look for the ``diff`` block in pipeline_output.json next to the
    experiment file. Returns None for full scans / when not found.
    Used to prepend an incremental-scan banner to CSV output.
    """
    data = _load_pipeline_output(experiment_path)
    if data is None:
        return None
    diff = data.get("diff")
    if isinstance(diff, dict) and diff.get("mode") == "incremental":
        return diff
    return None


def _load_not_analyzed_census(experiment_path: str) -> dict | None:
    """#928: the not-analyzed census (#718) as pipeline_output.json carries it
    under ``pipeline_stats.not_analyzed`` - the same block the JSON envelope,
    the HTML and SARIF reports and the human summary read. None when absent
    or empty (a fully-analyzed scan prints no line)."""
    data = _load_pipeline_output(experiment_path)
    if data is None:
        return None
    stats = data.get("pipeline_stats")
    census = stats.get("not_analyzed") if isinstance(stats, dict) else None
    return census if isinstance(census, dict) and census else None


def _format_census_line(census: dict) -> str:
    """Format the leading "# Not analyzed: ..." comment line for the CSV - the
    shared renderer the terminal summary and the human summary use."""
    return f"# Not analyzed: {format_census_human(census)}"


def _format_diff_banner(diff: dict) -> str:
    """Format the leading "# Incremental: ..." comment line for the CSV."""
    base = (diff.get("base_sha") or "")[:8]
    head = (diff.get("head_sha") or "")[:8]
    units_in = diff.get("units_in_diff")
    units_total = diff.get("units_total_parsed")
    scope = diff.get("scope") or ""
    units_str = ""
    if units_in is not None and units_total is not None:
        units_str = f", {units_in}/{units_total} units"
    scope_str = f", scope={scope}" if scope else ""
    return f"# Incremental: {base}..{head}{scope_str}{units_str}"


def load_json(path: str) -> dict:
    """Load JSON file."""
    return read_json(path)


def extract_file(unit_id: str) -> str:
    """Extract file path from unit ID (#719: the FIRST colon — the
    unit_generator's contract; the function part may carry colons)."""
    from core.analysis_core import split_unit_id
    return split_unit_id(unit_id)[0]


def get_stage1_verdict(result: dict) -> str:
    """Get the original Stage 1 verdict before Stage 2 modification.

    #623: every read in this module exports the STORED values verbatim BY
    DESIGN (a provenance export — the legacy insufficient_context spelling
    survives here while the HTML/CLI displays fold it to inconclusive's
    synonym via core.verdict_taxonomy.fold_legacy_finding; nothing
    programmatic recomputes buckets from the CSV)."""
    verification = result.get('verification', {})
    verification_note = result.get('verification_note', '')

    # If Stage 2 disagreed, extract original from verification_note.
    # THE T1's F1 ORDERING: the note parses FIRST — it exists only on
    # disagreed rows and ALWAYS carries the Stage-1 original, while
    # `consistency_update.from` holds the PRE-REWRITE finding, which on a
    # disagreed-then-rewritten row is Stage 2's correction (the apply loop
    # reads raw_old = correct_finding or finding — finding_verifier.py) —
    # reading the record first would export Stage-2's verdict as Stage-1.
    if verification_note and 'Changed from' in verification_note:
        # Format: "Changed from X to Y"
        parts = verification_note.split()
        for i, p in enumerate(parts):
            if p == 'from' and i + 1 < len(parts):
                return parts[i + 1]

    # #682: an AGREED row the consistency pass rewrote carries no
    # verification_note — the record the apply loop writes
    # (`consistency_update.from`, finding_verifier.py) holds the Stage-1
    # original. Read it AFTER the note parse (the F1 ordering: on a
    # disagreed row the record's `from` is Stage-2's correction, and the
    # note — which carries the true Stage-1 original — must win).
    consistency_update = result.get('consistency_update', {})
    if isinstance(consistency_update, dict) and consistency_update.get('from'):
        return str(consistency_update['from'])

    # If Stage 2 agreed, current finding is Stage 1's finding
    # Fall back to 'verdict' so a verdict-only result exports its verdict, not blank.
    if verification.get('agree', True):
        # #623: the CSV exports the STORED values verbatim BY DESIGN (a
        # provenance export — the legacy insufficient_context spelling survives
        # here while the HTML/CLI displays fold it to inconclusive's synonym;
        # nothing programmatic recomputes buckets from the CSV).
        return result.get('finding') or result.get('verdict', '')

    # If disagreed but no note, try to infer
    # The verification.correct_finding is Stage 2's, so current finding should be Stage 2's
    # This is a fallback - ideally verification_note should exist
    return result.get('finding') or result.get('verdict', '')


def export_csv(experiment_path: str, dataset_path: str, output_path: str):
    """
    Export experiment results to CSV.

    Args:
        experiment_path: Path to experiment results JSON
        dataset_path: Path to dataset JSON (for unit code and agentic context)
        output_path: Path for output CSV
    """
    # Load data
    experiment = load_json(experiment_path)
    # fa17 TRUST BOUNDARY: normalize model-supplied `results` to dicts-only once
    # at load so the CSV row loop below is safe (fa15/fa16 per-loop filter kept
    # as defense-in-depth).
    normalize_results(experiment)
    dataset = load_json(dataset_path)

    # Build unit lookup by ID
    units_by_id = {}
    for unit in dataset.get('units', []):
        unit_id = unit.get('id', '')
        units_by_id[unit_id] = unit

    # Prepare CSV rows
    rows = []
    # FAM-ROBUST (fa16): `results` is model-supplied; a non-Anthropic model can
    # emit a bare string/number where a result dict is expected. Drop non-dict
    # elements at loop entry so every `.get()` below is safe (mirrors the fa15
    # guard in core/reporter.py).
    for result in [r for r in experiment.get('results', []) if isinstance(r, dict)]:
        route_key = result.get('route_key', '')

        # Get unit data from dataset
        unit = units_by_id.get(route_key, {})

        # Extract code from dataset
        code_field = unit.get('code', {})
        if isinstance(code_field, dict):
            unit_code = code_field.get('primary_code', '')
        else:
            unit_code = str(code_field) if code_field else ''

        # #326: read BOTH context keys — agentic mode (the default on both
        # entry points) writes agent_context, single-shot writes llm_context;
        # this exporter read llm_context only, so unit_description was empty
        # for every unit of an agentically enhanced dataset, and the enhancer's
        # own "error" classification marker (written to agent_context "so the
        # CSV shows honestly") never reached the CSV it was written for. The
        # analyzer's precedence: agent_context first, llm_context fallback.
        # Wave r1 (fable): a non-dict agent_context (hand-edited / foreign
        # dataset) degrades to a blank description, never an AttributeError
        # (the analyzer's guard convention).
        agent_context = unit.get('agent_context')
        if not isinstance(agent_context, dict):
            agent_context = {}
        llm_context = unit.get('llm_context')
        if not isinstance(llm_context, dict):
            llm_context = {}
        # The key names differ: agentic's context text is
        # classification_reasoning, single-shot's is reasoning. Map both —
        # a naive two-key fallback would leave the column empty in agentic mode.
        unit_description = (
            agent_context.get('classification_reasoning')
            or llm_context.get('reasoning')
            or '')
        if len(unit_description) > 500:
            unit_description = unit_description[:500]
        agentic_classification = (
            agent_context.get('security_classification')
            or llm_context.get('security_classification')
            or '')

        # Get verification data from experiment result
        verification = result.get('verification') or {}

        # Determine Stage 1 verdict (before Stage 2 modification)
        stage1_verdict = get_stage1_verdict(result)

        # Stage 2 verdict is the final finding
        # Fall back to 'verdict' so a verdict-only result exports its verdict, not blank.
        # raw by design — see get_stage1_verdict's docstring (#623)
        stage2_verdict = result.get('finding') or result.get('verdict', '')

        # Build row
        row = {
            'file': extract_file(route_key),
            'unit_id': route_key,
            'unit_description': unit_description,
            'unit_code': unit_code,
            # #215: the rankable severity — the stamped/model value, or the
            # same conservative derivation the reporter applies (so an old
            # scan's CSV still ranks).
            'severity': _severity_for(result),
            'severity_source': _severity_source_for(result),
            'stage2_verdict': stage2_verdict,
            'stage2_justification': verification.get('explanation', ''),
            'stage1_verdict': stage1_verdict,
            'stage1_justification': result.get('reasoning', ''),
            'stage1_confidence': result.get('confidence', ''),
            'agentic_classification': agentic_classification
        }
        # Neutralize CSV / formula injection on every cell before writing.
        rows.append({k: _csv_safe(v) for k, v in row.items()})

    # Write CSV
    fieldnames = [
        'file',
        'unit_id',
        'unit_description',
        'unit_code',
        'severity',
        'severity_source',
        'stage2_verdict',
        'stage2_justification',
        'stage1_verdict',
        'stage1_justification',
        'stage1_confidence',
        'agentic_classification'
    ]

    census = _load_not_analyzed_census(experiment_path)
    diff = _load_diff_block(experiment_path)

    with open(output_path, 'w', newline='', encoding='utf-8') as f:
        # Comment lines preceding the header — most CSV consumers
        # (Excel, Google Sheets, pandas with comment='#') ignore them,
        # while still being human-readable when opened raw.
        if census is not None:
            # #928: the census above the incremental banner when one is present
            f.write(_format_census_line(census) + "\n")
        if diff is not None:
            f.write(_format_diff_banner(diff) + "\n")
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    print(f"Exported {len(rows)} rows to {output_path}")

    # Summary
    findings = {}
    for row in rows:
        f = row['stage2_verdict']
        findings[f] = findings.get(f, 0) + 1
    print(f"Findings: {findings}")


def main():
    parser = argparse.ArgumentParser(description='Export experiment results to CSV')
    parser.add_argument('experiment', help='Path to experiment results JSON')
    parser.add_argument('dataset', help='Path to dataset JSON')
    parser.add_argument('output', nargs='?', default='results.csv', help='Output CSV path (default: results.csv)')

    args = parser.parse_args()

    export_csv(args.experiment, args.dataset, args.output)


if __name__ == '__main__':
    main()
