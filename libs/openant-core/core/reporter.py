"""
Report generation wrapper.

Wraps the existing report generators:
- report/html_report.py — HTML report with Chart.js
- report/csv_export.py  — CSV export
- report/generator.py  — LLM-based summary and disclosure documents

Also provides ``build_pipeline_output()`` which assembles analysis results
into the ``pipeline_output.json`` format consumed by ``python -m report``
and ``run_dynamic_tests()``.
"""

import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from core.scan_census import census_from_step_summary
from core.schemas import ReportResult
from core.language_registry import fence_for_path
from core.verdict_taxonomy import (DISCLOSURE_ELIGIBLE, coerce_cwe_id,
                                    fold_legacy_finding)
from core.verdict_taxonomy import (SEVERITIES, SEVERITY_FINDING_VERDICTS,
                                   severity_display_verdict)
from utilities.child_interp import child_interpreter_env
from utilities.file_io import normalize_results, open_utf8, read_json, write_json

# Root of openant-core
_CORE_ROOT = Path(__file__).parent.parent


def _load_diff_metadata(scan_dir: str) -> dict | None:
    """Return a summary dict if this scan dir contains a diff_manifest.json.

    Combines fields from diff_manifest.json and diff_filter.report.json so the
    HTML/report consumers have one place to read PR/incremental metadata.
    """
    manifest_path = os.path.join(scan_dir, "diff_manifest.json")
    if not os.path.exists(manifest_path):
        return None
    try:
        manifest = read_json(manifest_path)
    except Exception as e:
        # #714 (#257's pattern): read_json opens strict UTF-8 — a
        # bad-encoding manifest raises UnicodeDecodeError (a ValueError),
        # outside the old (json.JSONDecodeError, OSError) clause, so the
        # degrade path ABORTED instead of degrading. The degrade contract:
        # an unreadable optional sidecar means "no diff" — the report
        # builds without the diff block, never crashes on it.
        print(f"WARNING: could not read {manifest_path}: {e}", file=sys.stderr)
        return None
    # the shape guard (the _load_reachability_metadata site's own
    # precedent): a valid-JSON but non-dict manifest degrades to "no
    # diff" too — the manifest is pipeline-produced, so a wrong top-level
    # type is corruption, and corruption must not abort report building
    if not isinstance(manifest, dict):
        return None
    out = {
        "mode": "incremental",
        "base_ref": manifest.get("base_ref"),
        "base_sha": manifest.get("base_sha"),
        "head_sha": manifest.get("head_sha"),
        "scope": manifest.get("scope"),
        "pr_number": manifest.get("pr_number") or None,
        "changed_files": len(manifest.get("changed_files") or []),
    }
    filter_report = os.path.join(scan_dir, "diff_filter.report.json")
    if os.path.exists(filter_report):
        try:
            stats = read_json(filter_report)
        except Exception as e:
            # #714 (#257's pattern): same strict-UTF-8 abort class — the
            # diff block degrades to "no filter stats", never crashes.
            # The try wraps ONLY the read (D1, the r1 review): a valid-JSON
            # but non-dict filter report is a shape error, not a read
            # error — it degrades below via the .get() guards, not through
            # a "could not read" message that would be false.
            print(f"WARNING: could not read {filter_report}: {e}",
                  file=sys.stderr)
        else:
            # the shape guard: a valid-JSON but non-dict filter report
            # degrades to "no filter stats" silently — a read failure
            # warns, a shape failure just lacks the keys (the warning
            # text says "could not read", which would be false here)
            if isinstance(stats, dict):
                out["units_in_diff"] = stats.get("selected")
                out["units_total_parsed"] = stats.get("total")
                out["callers_added"] = stats.get("callers_added") or 0
                out["fallback_file_match"] = stats.get("fallback_file_match") or 0
    return out


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# Map language hints to the code-fence language tag used in Markdown.
# Fence tags come from the language registry, resolved per FILE. The old
# module-level map was keyed by the SCAN-WIDE language, which mislabelled every
# file whose extension implied a different tag than the scan's primary
# language — a `.ts` file in a "javascript" scan was fenced as ```javascript
# even before multi-language scanning existed.


def _coerce_to_str(value) -> str:
    """Convert a model-returned field to a plain string.

    Pipeline prompts (``prompts/vulnerability_analysis.py``,
    ``prompts/verification_prompts.py``) request string-typed fields
    like ``attack_vector`` and ``verification_explanation``. Different
    providers honor that schema with varying fidelity — Claude
    reliably returns strings, while GPT-4o sometimes structures the
    same field as a dict (``{"type": "...", "description": "..."}``)
    or a nested object.

    Rather than crash on the next ``.join`` or string concatenation
    when a model strays, coerce defensively at every consumption
    site. Strings pass through. ``None`` becomes ``""``. Dicts/lists
    get ``json.dumps``-serialised. Anything else falls back to
    ``str()``. The result is always safe to feed into ``.join`` or
    concatenation.
    """
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    try:
        return json.dumps(value)
    except (TypeError, ValueError):
        return str(value)


def _build_vulnerable_code_section(file_path: str, code: str, language: str | None) -> str:
    """Build a pre-rendered Markdown `## Vulnerable Code` section.

    The disclosure generator splices this verbatim into the LLM prompt so the
    model cannot rewrite the snippet. Prior behaviour (asking the LLM for a
    "minimal code snippet") produced fabricated code in DISCLOSURE_01/05.
    """
    if not code:
        return ""
    # Resolve by the finding's own file; fall back to the scan language only
    # when the path carries no recognizable extension.
    fence_lang = fence_for_path(file_path, fallback=language)
    return (
        "## Vulnerable Code\n\n"
        f"`{file_path}`:\n\n"
        f"```{fence_lang}\n{code}\n```"
    )


# ---------------------------------------------------------------------------
# Deduplication — collapse caller/callee pairs
# ---------------------------------------------------------------------------

def _dedup_caller_callee(
    confirmed: list[dict],
    all_results: list[dict],
    call_graph_path: str,
) -> list[dict]:
    """Remove callee findings that are only reachable via a single caller
    with the same CWE.

    This prevents the same vulnerability from being reported twice when
    a function like ``get_user()`` is the only caller of ``run_query()``
    and both share the same vulnerability class.

    Matches on CWE (integer) instead of attack_vector (LLM free text)
    because CWE is stable across runs while attack_vector varies.
    CWE-0 (unknown) never matches — two unknowns shouldn't collapse.
    """
    # FAM-ROBUST: `confirmed` and `all_results` are model-supplied lists. A
    # non-Anthropic model can emit a bare string/number where a finding dict
    # is expected; drop non-dict elements up front so every `.get()` below —
    # and this helper when called standalone — is safe.
    confirmed = [f for f in confirmed if isinstance(f, dict)]
    all_results = [r for r in all_results if isinstance(r, dict)]

    if not os.path.isfile(call_graph_path):
        return confirmed

    try:
        cg_data = read_json(call_graph_path)
    except Exception as e:
        # #714 (#257's pattern): a bad-encoding call_graph.json aborted
        # the confirmation path instead of degrading to the input set
        print(f"WARNING: could not read {call_graph_path}: {e}",
              file=sys.stderr)
        return confirmed

    # the shape guard (B1, the r1 review): same precedent — a valid-JSON
    # but non-dict call graph degrades to the input confirmed set
    if not isinstance(cg_data, dict):
        return confirmed

    reverse_cg = cg_data.get("reverse_call_graph", {})

    # Build a lookup: route_key → cwe_id for confirmed findings.
    cwe_by_key: dict[str, int] = {}
    for f in confirmed:
        rk = f.get("route_key") or f.get("unit_id", "")
        cwe = f.get("cwe_id")
        if cwe is None:
            full = next(
                (r for r in all_results
                 if (r.get("route_key") or r.get("unit_id")) == rk),
                None,
            )
            cwe = full.get("cwe_id", 0) if full else 0
        cwe_by_key[rk] = cwe

    # Identify callees to remove.
    remove_keys: set[str] = set()
    # #725: every collapse edge (callee -> the sole caller it collapses into),
    # kept so the groups of findings the edges join can be checked for a
    # surviving representative.
    collapse_into: dict[str, str] = {}
    for callee_key, callers in reverse_cg.items():
        if len(callers) != 1:
            continue  # multiple callers — not safe to collapse
        caller_key = callers[0]
        if caller_key not in cwe_by_key or callee_key not in cwe_by_key:
            continue  # one of them wasn't confirmed — skip
        caller_cwe = cwe_by_key[caller_key]
        callee_cwe = cwe_by_key[callee_key]
        if caller_cwe and caller_cwe != 0 and caller_cwe == callee_cwe:
            remove_keys.add(callee_key)
            collapse_into[callee_key] = caller_key

    # #725: no group may lose every finding. Findings joined by collapse
    # edges form a group; a chain's head is never a removal target, so a
    # chain keeps it. In a call cycle (mutual recursion) every member is
    # another member's sole callee — and a self-call is its own — so every
    # member would be removed and the cycle's findings would vanish
    # entirely. When a group's every member is slated for removal, the
    # lexicographically first key of the group's CYCLE survives as its
    # representative.
    if remove_keys:
        _parent: dict[str, str] = {}

        def _find(x: str) -> str:
            _parent.setdefault(x, x)
            while _parent[x] != x:
                _parent[x] = _parent[_parent[x]]
                x = _parent[x]
            return x

        for callee_key, caller_key in collapse_into.items():
            _rc, _rp = _find(callee_key), _find(caller_key)
            if _rc != _rp:
                _parent[_rc] = _rp
        _groups: dict[str, list[str]] = {}
        for key in _parent:
            _groups.setdefault(_find(key), []).append(key)
        for _members in _groups.values():
            if all(k in remove_keys for k in _members):
                # r1-F1: the representative comes from the CYCLE, never from
                # a chain hanging below it (a leaf that merely sorts first
                # would survive while both cycle members collapse — the
                # callee-into-caller policy inverted). Every member of an
                # all-removed group has an out-edge, so walking from any
                # member reaches the cycle; the survivor is the first key
                # of the cycle itself.
                _seen: list[str] = []
                _seen_set: set[str] = set()
                _cur = min(_members)
                while _cur not in _seen_set:
                    _seen.append(_cur)
                    _seen_set.add(_cur)
                    _cur = collapse_into[_cur]
                _representative = min(_seen[_seen.index(_cur):])
                remove_keys.discard(_representative)
                # r1-F3: a lone self-call is a group of one that was never
                # really deduplicated — nothing to announce
                if len(_members) > 1:
                    print(f"[Report] Kept {_representative} as the surviving representative "
                          "of a caller/callee cycle", file=sys.stderr)

    if not remove_keys:
        return confirmed

    deduped = [
        f for f in confirmed
        if (f.get("route_key") or f.get("unit_id", "")) not in remove_keys
    ]
    removed = len(confirmed) - len(deduped)
    print(f"[Report] Deduplicated {removed} caller/callee finding(s)", file=sys.stderr)
    return deduped


# ---------------------------------------------------------------------------
# Pipeline output builder
# ---------------------------------------------------------------------------

def finding_identity_key(file_path: str, function: str, cwe_id: int) -> str:
    """#314: a run-stable identity for a finding — a short hash over the
    stable triple (location file, function, CWE).

    The finding's DISPLAY ID (#706) is derived FROM this key
    (``_finding_display_id``): the old positional VULN-NNN was assigned by
    list position — drop or add one finding anywhere but the end and every
    later ID shifted, so it was not a durable identifier across runs (a
    triage spreadsheet or suppression list silently retargeted). The
    identity key is derived from the finding's identity, not its position;
    short + hex so it stays human-auditable alongside the join."""
    import hashlib
    try:
        cwe_val = int(cwe_id or 0)
    except (TypeError, ValueError):
        cwe_val = 0
    payload = f"{file_path}|{function}|{cwe_val}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:12]


def _finding_cwe(finding: dict, full_result: dict) -> int:
    """#706: the ONE shared CWE extraction for a confirmed finding — the
    pre-pass (the identity list) and the emission loop MUST derive the same
    triple, or the display ID names a different identity than the emitted
    identity_key (the fable-r2 F-A/F-C catch: the pre-pass's copy had
    drifted — a non-dict vulnerabilities element crashed it, and its cwe
    fallback chain missed the full_result source). Mirrors the loop's own
    read exactly, including the non-dict-element guard."""
    vulns = finding.get("vulnerabilities", [])
    # the non-dict-element guard (the loop's own comment: a model can
    # return vulnerabilities=["str"])
    vuln = vulns[0] if vulns and isinstance(vulns[0], dict) else {}
    try:
        return int(vuln.get("cwe_id") or finding.get("cwe_id")
                   or full_result.get("cwe_id") or 0)
    except (TypeError, ValueError):
        return 0


def _finding_display_id(
        identity_key: str,
        all_identities: "list[str] | tuple[str, ...]",
        seen: "set[str] | frozenset[str]") -> str:
    """#706: the operator-visible finding ID — identity-derived, not
    positional.

    #416 deferred this half of #314's third suggestion as "a schema-design
    change"; with the identity key derived one line above the positional
    assignment, the deferred work is a RENAME. A positional VULN-NNN is not
    stable across runs (any insertion renumbers everything after it), and
    consumers that carry an ID across runs — a triage spreadsheet, a
    suppression list, a cross-reference in a disclosure body — silently
    retarget. The display ID is now the VULN- prefix + the identity key's
    leading hex, naming the identity it came from (human-orderable it is
    not — the issue accepts that).

    TWO-PASS, ORDER-INDEPENDENT (the fable-r1 F1 catch: the first draft's
    seen-set ladder made a 6-hex prefix collision resolve by LIST ORDER —
    an inserted finding sharing a prefix took the short form and SILENTLY
    RETARGETED it, the exact defect this fix exists to remove). Each
    identity takes the shortest width in (6, 8, 10, 12) whose prefix is
    unique against every OTHER identity in the set — so when two
    identities share a 6-hex prefix, BOTH extend to 8: the short form
    names nobody, and no id ever names a different finding.

    The DISCLOSED RESIDUAL: an ID may LENGTHEN when a colliding finding
    joins the set (the 6-char form becomes the 8-char form) — a visible
    diff, never a silent retarget; the ids are a function of the set, not
    the list order. An exact duplicate identity (the same
    file/function/CWE twice in one list — the same finding) matches every
    width against its twin and falls to the positional ``#n`` last resort,
    deterministic within the run.
    """
    prefix = "VULN-"
    for width in (6, 8, 10, 12):
        cand = prefix + identity_key[:width]
        others = {prefix + k[:width] for k in all_identities
                  if k != identity_key}
        if cand not in others:
            if cand not in seen:
                return cand
            # an exact duplicate already holds this width's form (the twin
            # shares the identity, so it is invisible to the k != filter
            # above) — fall to the positional ladder
            break
    n = 2
    while f"{prefix}{identity_key}#{n}" in seen:
        n += 1
    return f"{prefix}{identity_key}#{n}"


# #707 FOLLOW-UP — THE DENOMINATOR HALF OF THE MALFORMED-RECORD GATE.
#
# The per-language aggregate below derives `reduction_percentage` from BOTH
# counts, so the gate that admits a record into the sum must validate BOTH.
# It validated only `reachable_units`, and the summing loop adds each side
# INDEPENDENTLY — so a record carrying a valid kept count beside a missing or
# non-integer `original_units` was admitted, then contributed to the NUMERATOR
# and not to the DENOMINATOR. The scan-wide figures could ship more reachable
# units than total units with a NEGATIVE reduction. Executed on the
# two-language fixture python{units 20, rf 10/20} + go{units 500, kept 50, no
# `original_units`}: reachable_units=60, original_units=20,
# reduction_percentage=-200.0 — the exact invariant #707 exists to establish,
# failing on a narrower input than its own falsifier was written against, and
# identically for `original_units` given as the string "500" or as a bool.
#
# WHY THE PREDICATE IS A NAMED HELPER AND NOT AN INLINE `or`: the fields the
# reduction reads are a SET, and the defect was that the gate knew only one
# member of it. A list the gate iterates cannot fall out of step with the
# arithmetic the way two hand-written isinstance pairs did; a future count
# entering the reduction is added HERE, once.
_REDUCTION_COUNT_FIELDS = ("reachable_units", "original_units")


def _unusable_reduction_counts(rec: dict) -> list[str]:
    """The reduction-bearing fields this record cannot supply as a unit count.

    `bool` is excluded EXPLICITLY because it is an `int` subclass: without that
    clause `True` passes as a count and sums as 1, which is how the numerator
    guard was already written and why the mirror needs the same tooth."""
    return [k for k in _REDUCTION_COUNT_FIELDS
            if not isinstance(rec.get(k), int) or isinstance(rec.get(k), bool)]


def _malformed_record_warning(lang: str, reason: str) -> str:
    """The ONE malformed-record sentence, built in one place so the three
    emitting sites cannot drift. With `reason` == "no integer reachable_units"
    this reproduces the pre-repair text BYTE-FOR-BYTE — the numerator case's
    wording is unchanged; only the newly-caught denominator case says so."""
    return (f"{lang}: its reachability record is malformed ({reason}) — "
            "treated as unfiltered, its units counted as fully reachable on "
            "both sides.")


def _load_reachability_metadata(scan_dir: str) -> dict | None:
    """Return the reachability-filter record for this scan, if one exists.

    The parse step (``core/parser_adapter.apply_reachability_filter``) stamps
    the true kept-unit count onto ``<scan_dir>/dataset.json`` under
    ``metadata.reachability_filter``. The reporter reads it so
    ``pipeline_stats.reachable_units`` reflects reality instead of assuming
    every analyzed unit is reachable. Returns ``None`` when the dataset or the
    record is absent/unreadable (an unfiltered scan, or a parser that recorded
    none). #707 closed the multi-language half of #251's deferral: the merge
    now carries each language's record under ``metadata.per_language``, and
    this reader SUMS across languages when any record is present (an
    unfiltered language contributing its whole unit count to both sides, so
    the numerator's scope always matches the denominator's) — falling back to
    the top-level single record (the pre-#707 shape) for datasets without
    per-language records.
    """
    dataset_path = os.path.join(scan_dir, "dataset.json")
    if not os.path.exists(dataset_path):
        return None
    try:
        dataset = read_json(dataset_path)
    except Exception as e:
        # #714 (#257's pattern): the issue's own executed repro — a
        # bad-encoding dataset.json raised UnicodeDecodeError out of this
        # helper and aborted report building entirely
        print(f"WARNING: could not read {dataset_path}: {e}", file=sys.stderr)
        return None
    if not isinstance(dataset, dict):
        return None
    metadata = dataset.get("metadata")
    if not isinstance(metadata, dict):
        return None
    rf = metadata.get("reachability_filter")
    if not isinstance(rf, dict):
        rf = None
    # #707: the per-language accounting. The merge (dataset_merge) carries
    # each language's own reachability_filter record under
    # metadata.per_language[lang]; when ANY language's record is present,
    # the scan-wide figures are the SUM across languages — an UNFILTERED
    # language (no record) contributes its whole unit count to BOTH sides
    # (its units are all reachable), so the numerator's language scope
    # always matches the denominator's. Falls back to the top-level
    # single record (the pre-#707 shape, still written for the first
    # language) when no per-language records exist.
    # F6 (the fable-r1 latent-precedence catch): a top-level record that
    # already carries its own per_language block IS the scanner's newer
    # scan-wide aggregate (the post-LLM refilter path) — it outranks the
    # merge's parse-time per-language records. N1 (the fable-r2 catch):
    # the scanner's per_language values are FULL RECORDS, not ints — the
    # artifact's reachability_per_language contract is {lang: kept-int},
    # so project the kept count here (never the raw record dicts).
    if isinstance(rf, dict) and isinstance(rf.get("per_language"), dict):
        pl = rf["per_language"]
        if all(isinstance(v, dict) for v in pl.values()):
            projected = {}
            for lang, rec in pl.items():
                kept = rec.get("reachable_units") if isinstance(rec, dict) else None
                if isinstance(kept, int) and not isinstance(kept, bool):
                    projected[lang] = kept
            if projected:
                rf = dict(rf)
                rf["per_language"] = projected
        return rf
    per_lang = metadata.get("per_language")
    if not isinstance(per_lang, dict):
        return rf
    records = {}
    unfiltered_langs = []
    malformed = []
    malformed_reason: dict[str, str] = {}
    for lang, block in per_lang.items():
        if not isinstance(block, dict):
            continue
        rec = block.get("reachability_filter")
        units = block.get("units")
        if isinstance(rec, dict):
            bad = _unusable_reduction_counts(rec)
            if bad:
                # a malformed record: a count the reduction READS is unknown.
                # Counting its units on the denominator only would fabricate
                # pruning (the fable-r1 F4 catch) — and counting them on the
                # numerator only fabricates NEGATIVE pruning, which is the
                # same defect mirrored. Name it and treat the language as
                # unfiltered (its units all reachable, both sides).
                malformed.append(lang)
                malformed_reason[lang] = "no integer " + " or ".join(bad)
                if isinstance(units, int) and not isinstance(units, bool):
                    unfiltered_langs.append((lang, units))
                continue
            records[lang] = rec
        elif isinstance(units, int) and not isinstance(units, bool):
            unfiltered_langs.append((lang, units))
    if not records:
        if malformed and rf is None:
            # N6 (the fable-r2 catch): every record malformed — no
            # aggregate is possible, but the silent discard is worse than
            # the truth: name the languages in a record the consumer can
            # surface
            return {
                "reachable_units": sum(u for _, u in unfiltered_langs),
                "original_units": sum(u for _, u in unfiltered_langs),
                "reduction_percentage": 0,
                "warning": "; ".join(
                    _malformed_record_warning(lang, malformed_reason[lang])
                    for lang in malformed),
                "warnings": [
                    _malformed_record_warning(lang, malformed_reason[lang])
                    for lang in malformed],
                "per_language": {l: u for l, u in unfiltered_langs},
            }
        return rf
    reachable_total = 0
    original_total = 0
    warnings: list[str] = []
    kept_by_lang: dict[str, int] = {}
    numeric_keys = ("pruned_orphan_count", "pruned_in_dead_cluster_count",
                    "pruned_forward_called_by_reachable_count",
                    "structural_reachable_units", "units_newly_reachable",
                    "reachability_baseline_languages")
    numeric_sums = {k: 0 for k in numeric_keys}
    numeric_present: set[str] = set()
    pruned_by_file: dict = {}
    strings: dict[str, str] = {}
    guard_sum: dict = {}   # #722: the orphan guard's counters, summed (scanner parity)
    for lang, rec in records.items():
        og = rec.get("orphan_guard")
        if isinstance(og, dict):
            for gk in ("would_prune_units", "orphan_roots", "retained_units",
                       "pruned_after_guard"):
                gv = og.get(gk)
                if isinstance(gv, int) and not isinstance(gv, bool):
                    guard_sum[gk] = guard_sum.get(gk, 0) + gv
            guard_sum["languages"] = guard_sum.get("languages", 0) + 1
        kept = rec.get("reachable_units")
        if isinstance(kept, int) and not isinstance(kept, bool):
            reachable_total += kept
            kept_by_lang[lang] = kept
        orig = rec.get("original_units")
        if isinstance(orig, int) and not isinstance(orig, bool):
            original_total += orig
        w = rec.get("warning")
        if isinstance(w, str) and w:
            warnings.append(w)
        for k in numeric_keys:
            v = rec.get(k)
            if isinstance(v, int) and not isinstance(v, bool):
                numeric_sums[k] += v
                numeric_present.add(k)
        pbf = rec.get("pruned_by_file")
        if isinstance(pbf, dict):
            for fname, cnt in pbf.items():
                if isinstance(cnt, int):
                    pruned_by_file[fname] = pruned_by_file.get(fname, 0) + cnt
        for sk in ("blackout_advisory", "level_fallback_warning",
                   "reachability_baseline", "orphan_advisory"):
            sv = rec.get(sk)
            if isinstance(sv, str) and sv:
                # JOINED + ATTRIBUTED, never first-wins (the fable-r1 F2
                # catch: language B's advisory silently dropped re-opens
                # the #323/#520 misdiagnosis vector for the other half of
                # the scan)
                strings.setdefault(sk, []).append(f"{lang}: {sv}")
    for lang, units in unfiltered_langs:
        # an unfiltered language's units are all reachable: both sides
        reachable_total += units
        original_total += units
        kept_by_lang[lang] = units
    if unfiltered_langs:
        # N5 (the fable-r2 catch): a MALFORMED language is not "unfiltered" —
        # exclude it from the mixed-scan line (its own named warning follows)
        plain = [(l, u) for l, u in unfiltered_langs if l not in malformed]
        if plain:
            warnings.append(
                "Mixed scan: " + ", ".join(
                    f"{lang} ({units} units)" for lang, units in plain
                ) + " ran UNFILTERED (no reachability-filter record) — their "
                "units are counted as fully reachable on both sides of the "
                "scan-wide figures.")
    agg: dict = {
        "reachable_units": reachable_total,
        "original_units": original_total,
        "reduction_percentage": (
            round(100 * (1 - reachable_total / original_total), 1)
            if original_total else 0
        ),
        # the consumer reads the singular `warning` (one append) — the
        # joined forward keeps every language's warning visible through it
        "warning": "; ".join(dict.fromkeys(warnings)) if warnings else "",
        "warnings": list(dict.fromkeys(warnings)),
        "per_language": kept_by_lang,
    }
    for lang in malformed:
        agg["warnings"].append(
            _malformed_record_warning(lang, malformed_reason[lang]))
        if agg["warning"]:
            agg["warning"] += "; "
        agg["warning"] += agg["warnings"][-1]
    # F1 (the fable-r1 catch): PER-KEY present-only — a key is emitted only
    # when at least one language's record CARRIED it. Emitting all five
    # whenever any was seen fabricated structural_reachable_units: 0 /
    # units_newly_reachable: 0 for records that never had them — the exact
    # fabricated-zero class the #602 contract (20 lines below) forbids.
    for k in numeric_keys:
        if k in numeric_present:
            agg[k] = numeric_sums[k]
    if guard_sum:
        agg["orphan_guard"] = guard_sum   # present-only (the scanner's aggregate shape)
    if pruned_by_file:
        # N4 (the fable-r2 catch): the scanner's own aggregate caps this at
        # the top 20 files (scanner.py:205) — match it so the merge path
        # cannot bloat the artifact past the single-scan shape
        agg["pruned_by_file"] = dict(
            sorted(pruned_by_file.items(),
                   key=lambda kv: -kv[1])[:20])
    # the advisory joins (N2, the fable-r2 catch: the consumer already
    # forwards each advisory key standalone into reachability_warnings —
    # folding them into `warning` too double-appended; the join stays on
    # the advisory keys, the warnings channel carries them once)
    for sk, vals in strings.items():
        agg[sk] = "; ".join(dict.fromkeys(vals))
    # F3 (the fable-r1 catch): the effective level claimed scan-wide only
    # when every record AGREES — a mixed-level scan claims nothing (the
    # scanner's own refilter-aggregate precedent), never one language's
    # level for the whole scan
    levels = {rec.get("effective_processing_level")
              for rec in records.values()
              if isinstance(rec.get("effective_processing_level"), str)
              and rec.get("effective_processing_level")}
    if len(levels) == 1:
        agg["effective_processing_level"] = next(iter(levels))
    elif len(levels) > 1:
        agg["warnings"].append(
            "Mixed effective processing levels across languages: "
            + ", ".join(sorted(levels))
            + " — no single scan-wide level claimed.")
        agg["warning"] = (agg["warning"] + "; " + agg["warnings"][-1]
                          if agg["warning"] else agg["warnings"][-1])
    return agg


def _severity_fields(finding: dict) -> dict:
    """#215: the severity + severity_source record fields for one finding.

    FINDING-ONLY: rows whose final verdict is not vulnerable/bypassable
    carry NO severity (a "low" on a safe unit defeats the triage filter the
    reporter asked for). A model-supplied value threads present-only; a
    DERIVED value is RE-DERIVED from the FINAL verdict — Stage 2 reclassifies
    (finding_verifier rewrites `finding` in three places), and a stale
    Stage-1 stamp must not outrank the final verdict. Old artifacts that
    carry no severity at all land in the same derivation.
    """
    # Panel round-3: gates on the SHARED displayed verdict — a "Max
    # iterations reached" verification downgrades the row to inconclusive
    # (stripping its severity) exactly as report-data does, so pipeline
    # findings, CSV, and HTML/SARIF emit one rank for one row.
    verdict = severity_display_verdict(finding)
    if verdict not in SEVERITY_FINDING_VERDICTS:
        return {}
    sev = finding.get("severity")
    source = finding.get("severity_source")
    # ONLY a model-supplied value keeps its rank: a corrected value rides a
    # JSON repair whose extraction prompt may have fabricated it
    # (conservative-default), and a derived value went stale when Stage 2
    # reclassified the row — both re-derive from the FINAL verdict, with
    # their provenance labels preserved.
    if sev in SEVERITIES and source == "model":
        # Why "model" is exempt from re-derivation and derived/corrected
        # are not (panel doc item): "model" is the analysis-time LLM's own
        # impact assessment — exactly what the field records, so it cannot
        # go stale by a later verdict change the way a DERIVED stamp (a
        # verdict-mapped fallback the reclassification invalidated) or a
        # CORRECTED stamp (the repair prompt may have fabricated the
        # field) can. The "stale Stage-1 stamp" wording above names the
        # derived/corrected paths only, by design.
        return {"severity": sev, "severity_source": "model"}
    derived = "high" if verdict == "vulnerable" else "medium"
    return {"severity": derived,
            "severity_source": (source if source in ("corrected", "derived")
                               else "derived")}


def build_pipeline_output(
    results_path: str,
    output_path: str,
    repo_name: str | None = None,
    repo_url: str | None = None,
    language: str | None = None,
    commit_sha: str | None = None,
    application_type: str = "unknown",
    processing_level: str | None = None,
    step_reports: list[dict] | None = None,
    context_source: str = "none",
    threat_model_sha256: str | None = None,
    threat_model_warnings: list | None = None,
    # #322: the manual-override receipt fields (the R5 pattern — stderr is
    # discarded by CI; the artifact is the receipt). Present-only.
    manual_exclusions: int | None = None,
    manual_override_warnings: list | None = None,
    manual_override_filename: str = "",
    # #956: the rejected-override note ({"file", "reason"}) - present-only
    ignored_override_files: list | None = None,
    skipped_steps: list | None = None,
    skipped_step_reasons: dict | None = None,
    # #307: the multi-language coverage fields the CHANGELOG (2026-07-22)
    # says pipeline_output.json carries — it did not, and this producer had
    # no parameter for them. Present-only: None (absent upstream) stays
    # absent in the artifact; degraded=None means unknown, degraded=False
    # is a deliberate clean assertion.
    per_language: dict | None = None,
    parse_errors: list | None = None,
    excluded_languages: dict | None = None,
    degraded: bool | None = None,
    coverage: dict | None = None,
    # #600: the discovery block (the excluded dirs NAMED, per language) —
    # present-only beside coverage.
    discovery: dict | None = None,
    # #621: the attacker-model descriptor the verify step stamped (the
    # summary's server-rendered Methodology reads it verbatim). Present-only:
    # None (verify never ran / old callers) stays absent in the artifact.
    attacker_model: dict | None = None,
) -> tuple[str, int]:
    """Build ``pipeline_output.json`` from analysis results.

    Reads ``results.json`` or ``results_verified.json`` and transforms
    confirmed vulnerable/bypassable findings into the schema expected by
    ``report/generator.py`` and ``utilities/dynamic_tester``.

    Args:
        results_path: Path to ``results.json`` or ``results_verified.json``.
        output_path: Where to write ``pipeline_output.json``.
        repo_name: Repository name (e.g. ``"langchain-ai/langchain"``).
        repo_url: Repository URL.
        language: Primary language.
        commit_sha: Commit SHA being analyzed.
        application_type: App type for context (default ``"unknown"`` —
            #304: a caller that omits it gets the honest unknown, never a
            fabricated web_app).
        processing_level: The level REQUESTED on the CLI (``"reachable"``, etc.);
            ``pipeline_stats.effective_processing_level`` carries the level that
            actually ran when the Python-path fallback recorded one (#328).
        step_reports: Optional list of step report dicts for duration/cost info.
        context_source: Which path supplied the security model —
            ``"threat_model"`` (a file in the scanned repo), ``"generated"``
            (built-in generator), or ``"none"``. Recorded so a scan run under
            the wrong model is distinguishable from a correct one.
        threat_model_sha256: sha256 over the raw threat-model file bytes when
            one was loaded; ``None`` (key omitted) otherwise — never the empty
            hash.
        threat_model_warnings: over-permissive-model warnings to surface in the
            artifact + report header; ``None``/empty when there are none.

    Returns:
        A ``(output_path, findings_count)`` tuple: the *output_path* written
        to and the number of findings emitted into ``pipeline_output.json``.
    """
    print(f"[Report] Building pipeline_output.json...", file=sys.stderr)

    experiment = read_json(results_path)
    # fa17 TRUST BOUNDARY: normalize model-supplied `results` to dicts-only once
    # at load so every downstream count/iterator sees the same filtered list.
    normalize_results(experiment)
    # fa18 TRUST BOUNDARY: `confirmed_findings` shares this same
    # results_verified.json trust boundary and is iterated with `finding.get(...)`
    # below (and inside _dedup_caller_callee). Normalize it to dicts-only at the
    # same load point so a non-list value (which fa15's `[c for c in confirmed]`
    # guard would raise TypeError on) or non-dict elements can't crash the build.
    # Guard on presence: an ABSENT key must stay absent so the `confirmed is None`
    # fallback below (manual filter from `results`) still fires -- materializing
    # it to [] would silently skip that fallback.
    if "confirmed_findings" in experiment:
        normalize_results(experiment, "confirmed_findings")
    # FAM-ROBUST (fa15/fa16, kept as defense-in-depth): `results` is
    # model-supplied; a non-Anthropic model can emit a bare string/number where a
    # result dict is expected. Drop non-dict elements once at the entry so the
    # confirmed filter and the full_result `next(...)` lookup below never call
    # `.get()` on a non-dict.
    all_results = [r for r in experiment.get("results", []) if isinstance(r, dict)]
    code_by_route = experiment.get("code_by_route", {})
    metrics = experiment.get("metrics", {})

    # #744: the INCONCLUSIVE identity surface — the review path. The docs,
    # the HTML legend, and the remediation guidance all recommend manual
    # review for this verdict; the pipeline owed them identities, not a
    # bare count. PRESENT-ONLY: a run with no inconclusive rows writes no
    # block (no crying wolf on clean runs). The disclosure-drop is
    # UNCHANGED (a disclosure document is a shipped artifact, not a review
    # path — this block IS the review path).
    _inconclusive_findings = []
    for _r in all_results:
        # #744 (the r1-F5 catch): fold the legacy INSUFFICIENT_CONTEXT value
        # (the #623 promise: one function at every counting sink) — a
        # resume-adopted legacy row counts here exactly as it does in the
        # metrics, or the block under-reports beside the count.
        if fold_legacy_finding(
                str(_r.get("finding") or _r.get("verdict", "")).lower()) \
                != "inconclusive":
            continue
        _rk = _r.get("route_key") or _r.get("unit_id", "unknown")
        _inconclusive_findings.append({
            "file": _rk.split(":")[0] if ":" in _rk else "unknown",
            "function": (_rk.split(":", 1)[1] if ":" in _rk else _rk),
            "cwe_id": coerce_cwe_id(_r.get("cwe_id", 0)),
            "attack_vector": str(_r.get("attack_vector") or ""),
            "reasoning": str(_r.get("reasoning") or ""),
        })

    # Use confirmed_findings if present (verified results), else filter manually
    confirmed = experiment.get("confirmed_findings")
    if confirmed is None:
        # Filter on the FINAL verdict, not the `agree` flag. Stage 2 may
        # disagree on reason/CWE but still confirm vulnerable — those must
        # not be dropped. Unverified findings are included (no verification
        # dict = assumed confirmed).
        confirmed = [
            r for r in all_results
            if str(r.get("finding") or r.get("verdict", "")).lower() in ("vulnerable", "bypassable")
        ]

    # FAM-ROBUST: the `confirmed_findings` (verified-results) path comes straight
    # from model output and may contain non-dict elements; drop them before the
    # top-level `for finding in confirmed` loop `.get()`s each element.
    confirmed = [c for c in confirmed if isinstance(c, dict)]

    # ---------------------------------------------------------------
    # Dedup: collapse caller/callee pairs that share the same attack
    # vector. The call graph records A→B edges; if B is only reachable
    # through A and both have the same attack_vector, keep only A.
    # ---------------------------------------------------------------
    call_graph_path = os.path.join(
        os.path.dirname(os.path.abspath(results_path)), "call_graph.json"
    )
    # #423: the pre-dedup count is over the SAME population `vulnerable`
    # counts (the confirmed findings list) — NOT the analyze-stage metrics.
    # Stage-2 adjudication can retain/create vulnerabilities Stage-1
    # detection did not flag (a live run: detect 0 vulnerable, verify 2 that
    # stayed), so the metrics population and the findings population diverge
    # and the #289/#381 reconciliation contract (before >= after) broke,
    # emitting `"deduplicated": -2` — a count that can never be explained as
    # deduplication. Deriving both from one list makes the delta a TRUE
    # dedup delta.
    confirmed_before_dedup = len(confirmed)
    confirmed = _dedup_caller_callee(confirmed, all_results, call_graph_path)
    # #423 (wave r1): the disclosure/metrics overlap, split by the recount's
    # own predicates (the _write_verified_results recount in verifier.py) — the confirmed rows the recount
    # ALSO buckets into errors / needs_review, counted once (in vulnerable,
    # via the findings list) and subtracted from those buckets.
    _k_overlap_error = sum(1 for c in confirmed if c.get("error"))
    _k_overlap_needs = sum(
        1 for c in confirmed
        if not c.get("error")
        and isinstance(c.get("verification"), dict)
        and c["verification"].get("incomplete"))

    # #706 (the fable-r1 F1 fix — the two-pass derivation): precompute the
    # identity of every confirmed finding ONCE, in list order, so each
    # display ID can be derived against the WHOLE set (order-independent:
    # a shared 6-hex prefix makes BOTH findings extend, never one silently
    # taking the other's short form). The CWE extraction is the ONE shared
    # helper (_finding_cwe) — the loop's own read, verbatim, so the
    # pre-pass identity and the emitted identity_key agree by construction.
    _confirmed_identities: list[str] = []
    for finding in confirmed:
        route_key = finding.get("route_key") or finding.get("unit_id", "unknown")
        _file = route_key.split(":")[0] if ":" in route_key else "unknown"
        _func = route_key.split(":", 1)[1] if ":" in route_key else route_key
        _cwe = _finding_cwe(finding, next(
            (r for r in all_results
             if (r.get("route_key") or r.get("unit_id")) == route_key),
            finding))
        _confirmed_identities.append(finding_identity_key(_file, _func, _cwe))

    # Build findings in PipelineOutput schema
    findings_data = []
    # #706: the ids already assigned in THIS run — the exact-duplicate
    # ladder only (a DIFFERENT identity sharing a prefix extends via the
    # two-pass above; a SAME-identity duplicate falls here, deterministic
    # by list order within the run)
    _seen_display_ids: set[str] = set()
    for i, finding in enumerate(confirmed):
        route_key = finding.get("route_key") or finding.get("unit_id", "unknown")

        # Look up full result for extra fields
        full_result = next(
            (r for r in all_results
             if (r.get("route_key") or r.get("unit_id")) == route_key),
            finding,
        )

        # Extract vulnerability details from nested structure if present
        vulns = finding.get("vulnerabilities", [])
        # Truthiness only proves the list is non-empty, not that its first
        # element is a dict. A model can return vulnerabilities=["str"]; guard
        # the element with isinstance so the vuln.get(...) reads below can't
        # raise AttributeError. Same defensive-coercion class as _coerce_to_str.
        vuln = vulns[0] if vulns and isinstance(vulns[0], dict) else {}

        description = (
            vuln.get("description")
            or finding.get("reasoning")
            or full_result.get("reasoning")
        )

        vulnerable_code = vuln.get("vulnerable_code") or code_by_route.get(route_key)
        file_path = route_key.split(":")[0] if ":" in route_key else "unknown"
        vulnerable_code_section = _build_vulnerable_code_section(
            file_path=file_path,
            code=vulnerable_code,
            language=language,
        )

        impact = vuln.get("impact") or finding.get("attack_vector")

        steps_to_reproduce = vuln.get("steps_to_reproduce")
        if not steps_to_reproduce:
            # Some non-Anthropic models return structured objects where the
            # prompt asked for strings. Coerce defensively so a stray dict
            # in attack_vector / verification_explanation / data_flow
            # doesn't crash report generation. See ``_coerce_to_str``.
            parts = []
            if finding.get("attack_vector"):
                parts.append(_coerce_to_str(finding["attack_vector"]))
            # ``or {}`` only substitutes for FALSY values; a truthy non-dict
            # exploit_path (a string/list, which non-Anthropic models emit)
            # would slip through and crash ``.get``. Guard the type too.
            exploit_path = finding.get("exploit_path")
            if not isinstance(exploit_path, dict):
                exploit_path = {}
            data_flow = exploit_path.get("data_flow")
            if data_flow:
                # ``data_flow`` is meant to be ``list[str]`` (verify
                # schema), but a model can violate that. Coerce the
                # CONTAINER first — only join step-by-step when it really
                # is a sequence; otherwise coerce the whole value. A bare
                # iterate-and-join here would crash on a scalar, char-walk
                # a bare string, and drop a dict's values. See M3.
                if isinstance(data_flow, (list, tuple)):
                    flow_str = " -> ".join(_coerce_to_str(step) for step in data_flow)
                else:
                    flow_str = _coerce_to_str(data_flow)
                parts.append("Data flow: " + flow_str)
            # #534: read Stage 2's explanation from where the verify stage
            # actually writes it (finding["verification"]["explanation"]),
            # with the legacy top-level key as fallback — the old read was a
            # hook to a key NO PRODUCER wrote (the disclosure body could
            # assert what Stage 2 refuted).
            _v = finding.get("verification")
            if not isinstance(_v, dict):
                _v = {}
            _v_expl = _v.get("explanation") or finding.get("verification_explanation")
            if _v_expl:
                parts.append("Verification: " + _coerce_to_str(_v_expl))
            steps_to_reproduce = "\n\n".join(parts) if parts else None

        # Determine stage2 verdict.
        #
        # PR #69 F4: distinguish an INCOMPLETE verification from a genuine
        # rejection. R4-7 made the verifier fail-safe — on its four degenerate
        # paths (unparseable text / no tool calls / max iterations / finish
        # without `agree`) and on an adapter raise it returns ``agree=False``
        # but preserves the Stage-1 verdict and flags ``incomplete=True``.
        # ``agree=False`` alone is ambiguous: it can mean "Stage 2 disagreed"
        # OR "Stage 2 could not complete". Mapping the latter to "rejected" is
        # wrong (verify never rejected) and silently drops it from disclosures.
        # Map incomplete → "unverified" so it renders distinctly and stays
        # disclosure-eligible (surfaced for manual review).
        verification = finding.get("verification", {})
        # A non-Anthropic model can return ``verification`` as a truthy
        # non-dict (e.g. the string "agreed"); the ``.get`` calls below
        # would raise AttributeError and crash report generation. Coerce
        # to an empty dict — same read-side guard as exploit_path / M3.
        if not isinstance(verification, dict):
            verification = {}
        if verification.get("agree", False):
            stage2_verdict = "confirmed" if finding.get("exploit_path") else "agreed"
        elif verification.get("incomplete"):
            stage2_verdict = "unverified"
        elif verification:
            # #283: agree=False + COMPLETE does not mean "not a finding".
            # finding_verifier writes the corrected verdict onto
            # r["finding"] as its authoritative call; a disagreement that
            # reclassifies vulnerable -> bypassable (still real) must stay
            # DISCLOSURE_ELIGIBLE — the "final verdict, not the agree flag"
            # rule the stats side already uses (verifier.py:321,
            # _write_verified_results). Only a corrected verdict that is
            # ITSELF disclosure-dropped maps to "rejected".
            corrected = str(finding.get("finding") or finding.get("verdict", "")).lower()
            if corrected in ("vulnerable", "bypassable"):
                stage2_verdict = corrected
            else:
                stage2_verdict = "rejected"
        else:
            stage2_verdict = finding.get("finding", "vulnerable")

        _file = route_key.split(":")[0] if ":" in route_key else "unknown"
        _func = route_key.split(":", 1)[1] if ":" in route_key else route_key
        _identity = _confirmed_identities[i]
        findings_data.append({
            # #706: the display ID is IDENTITY-DERIVED (VULN- + the leading
            # hex of the identity key below) — a positional VULN-NNN was not
            # stable across runs (any insertion renumbered everything after
            # it). #314's suggestion 3, the half #416 deferred — now a
            # rename, not a redesign. See _finding_display_id.
            "id": _finding_display_id(_identity, _confirmed_identities,
                                      _seen_display_ids),
            # #314: the run-stable join key (see finding_identity_key) —
            # also the display ID's derivation source (#706).
            "identity_key": _identity,
            # (the seen-set update happens after the dict closes)
            "name": vuln.get("name", finding.get("finding", "Unknown Vulnerability")),
            "short_name": vuln.get("short_name", finding.get("verdict", "vuln")),
            "location": {
                # function is the exact complement of file so that
                # file + ":" + function == route_key round-trips (the cli.py
                # dynamic-test bridge reconstructs route_key from these two).
                # This drops the redundant file prefix that used to duplicate
                # ``file`` inside ``function`` (D3b).
                "file": route_key.split(":")[0] if ":" in route_key else "unknown",
                "function": route_key.split(":", 1)[1] if ":" in route_key else route_key,
            },
            "cwe_id": vuln.get("cwe_id") or finding.get("cwe_id") or full_result.get("cwe_id", 0),
            "cwe_name": vuln.get("cwe_name") or finding.get("cwe_name") or full_result.get("cwe_name", "Unknown"),
            "stage1_verdict": finding.get("verdict", finding.get("finding", "vulnerable")),
            "stage2_verdict": stage2_verdict,
            # #534: Stage 2's text reaches the disclosure prompt as OWN
            # record keys. Fresh-wins precedence (the verify dict is the
            # authoritative Stage-2 record — the same precedence as the
            # steps-rebuild path); coerced (dict-shaped explanations are a
            # real model-output class); the note is the TOP-LEVEL
            # verification_note the verifier actually writes; present-only.
            **({"verification_explanation":
                    _coerce_to_str(verification.get("explanation")
                                  or finding.get("verification_explanation"))}
               if (isinstance(verification, dict) and verification.get("explanation"))
               or finding.get("verification_explanation") else {}),
            **({"verification_note": finding["verification_note"]}
               if finding.get("verification_note") else {}),
            # #534 gate fold (fable+astra): the consistency pass rewrites
            # the verdict WITHOUT touching verification["explanation"] — the
            # banner can stamp an updated status beside the explanation that
            # argued for the original one. Carry the update present-only so
            # the banner can attribute the pre-update explanation correctly.
            **({"consistency_update": finding["consistency_update"]}
               if isinstance(finding.get("consistency_update"), dict) else {}),
            # #215 (partial repair): the two FINDING-SEMANTIC transit
            # fields — confidence (float 0.0-1.0 per the verdict schema,
            # json_corrector's _VULN_SCHEMA; NOT analysis_core.py's error-shape
            # default) and json_corrected (provenance: the finding's JSON
            # was model-repaired, json_corrector's vuln_mode normalization) — populated
            # upstream, surviving into results_verified.json, previously
            # DROPPED by this fixed-key record. Present-only: absent
            # upstream stays absent (never a fabricated 0/False — a REAL
            # falsy value threads through). elapsed_seconds/prompt_length
            # stay OUT (per-unit step telemetry, not finding metadata).
            **({"confidence": finding["confidence"]}
               if finding.get("confidence") is not None else {}),
            **({"json_corrected": finding["json_corrected"]}
               if finding.get("json_corrected") is not None else {}),
            # #215: a rankable severity on EVERY finding. Present-only for a
            # model/stamped value. Two coverage paths, distinct (panel doc
            # item): OLD results_verified.json artifacts are covered by the
            # READ-TIME derivation above for free; resumed PRE-PR checkpoint
            # rows are NOT — they are covered upstream by the prompt-template
            # fingerprint invalidation (the analysis prompt changed, so the
            # rows are re-analyzed, not adopted), not by this read-time path.
            **_severity_fields(finding),
            "description": description,
            "vulnerable_code": vulnerable_code,
            "vulnerable_code_section": vulnerable_code_section,
            "impact": impact,
            "suggested_fix": vuln.get("suggested_fix"),
            "steps_to_reproduce": steps_to_reproduce,
        })
        _seen_display_ids.add(findings_data[-1]["id"])

    # Compute costs and durations from step reports
    costs = {}
    durations = {}
    # #302: Stage 2's SCOPE from the verify step report — the denominator
    # (adjudicated N of M analyzed units; the rest were not re-examined) and
    # the direction of its changes, so the summary generator's single input
    # can state them. Present-only: absent when no verify step ran.
    _verify_scope: dict = {}
    for sr in (step_reports or []):
        if sr.get("step") == "verify":
            _vs = sr.get("summary", {})
            if isinstance(_vs, dict):
                for _k in ("findings_input", "units_analyzed_total",
                           "downgraded", "upgraded"):
                    if isinstance(_vs.get(_k), int) and not isinstance(
                            _vs.get(_k), bool):
                        _verify_scope[_k] = _vs[_k]
                if _vs.get("same_model_verification") is not None:
                    _verify_scope["same_model_verification"] = bool(
                        _vs["same_model_verification"])
            break

    # #535: re-source the Stage-1 population facts from the step reports
    # (the same pattern as _verify_scope). units_analyzed's old formula
    # (total_units - metrics.errors) is exact on the analyze-only path but
    # contaminated whenever verify ran: results_verified's recount buckets a
    # Stage-2 verify ERROR on an already-analyzed unit into `errors`, so a
    # 120-analyzed run with one verify error reported 119 analyzed. The
    # analyze step report's own `analyzed` is the authoritative Stage-1
    # count. parsed_units: the parse stage's total (the pre-filter
    # population — original_units is NOT a reliable parse count; it falls
    # back to total_units when no reachability record exists).
    _stage1_stats: dict = {}
    for sr in (step_reports or []):
        _ss = sr.get("summary")
        if not isinstance(_ss, dict):
            continue
        if sr.get("step") == "parse":
            if isinstance(_ss.get("total_units"), int) and not isinstance(
                    _ss.get("total_units"), bool):
                _stage1_stats["parsed_units"] = _ss["total_units"]
        elif sr.get("step") == "analyze":
            # #535: analyzed is flat; the error count lives under
            # error_count (the #285 key) with verdicts.errors nested —
            # the flat `errors` key has no producer here.
            if isinstance(_ss.get("analyzed"), int) and not isinstance(
                    _ss.get("analyzed"), bool):
                _stage1_stats["units_analyzed"] = _ss["analyzed"]
            _err = _ss.get("error_count")
            if not isinstance(_err, int) or isinstance(_err, bool):
                _v = _ss.get("verdicts")
                _err = _v.get("errors") if isinstance(_v, dict) else None
            if isinstance(_err, int) and not isinstance(_err, bool):
                _stage1_stats["stage1_errors"] = _err
            # #718: the not-analyzed census (the incomplete-scan contract)
            # — the step report's own shape (present-only; validated by the
            # reader, never trusted raw), threaded so the envelope's
            # pipeline_stats carries the per-reason counts every downstream
            # surface (the Go HTML/SARIF, the CSV, the human summary) reads
            _census = census_from_step_summary(_ss)
            if _census:
                _stage1_stats["not_analyzed"] = _census

    if step_reports:
        for sr in step_reports:
            step = sr.get("step", "unknown")
            # #535: `is not None` — a $0 or <0.5s step is a REAL step
            # (parse), not an absence; truthiness dropped it from the tables.
            if sr.get("cost_usd") is not None:
                costs[step] = {"actual": sr["cost_usd"]}
            if sr.get("duration_seconds") is not None:
                durations[step] = sr["duration_seconds"]

    # Populate skipped_steps from the authoritative ScanResult skip data. The
    # reporter is otherwise blind to skips (it reads only cost/duration above),
    # so pipeline_stats.skipped_steps was always [] — a crashed/skipped step
    # (most importantly a non-aborting Stage-2 verify failure) then rendered in
    # the human summary as "No steps were skipped", indistinguishable from a
    # clean fully-verified scan. Report-fidelity only: per-finding disclosure is
    # unchanged (unverified findings stay included, labeled stage2_verdict
    # 'vulnerable' vs 'confirmed'); this does NOT gate disclosure.
    _skip_reasons = skipped_step_reasons or {}
    skipped_steps_detail = [
        {"step": s, "reason": _skip_reasons.get(s, "")}
        for s in (skipped_steps or [])
    ]

    total_units = metrics.get("total", len(all_results))

    # F1: report the TRUE reachable count from the reachability filter's record
    # (persisted to <scan_dir>/dataset.json by the parse step) instead of
    # fabricating reachable_units = total_units. Surfacing original_units +
    # the reduction makes the pruning visible (a report that showed only the
    # kept count gave no hint units were pruned — the neqo misdiagnosis vector).
    # When no record exists but a filtering level was requested, warn rather
    # than silently assert full reachability (the free-function-parser /
    # not-recorded blind spot); also surface any blackout warning the filter
    # recorded (previously written to metadata only, with no report consumer).
    _reach = _load_reachability_metadata(
        os.path.dirname(os.path.abspath(results_path))
    )
    reachability_warnings: list[str] = []
    _reach_telemetry: dict = {}
    reachability_filter_applied = _reach is not None
    reachable_units = total_units
    original_units = total_units
    reachability_reduction_percentage = None
    if _reach is not None:
        if isinstance(_reach.get("reachable_units"), int):
            reachable_units = _reach["reachable_units"]
        if isinstance(_reach.get("original_units"), int):
            original_units = _reach["original_units"]
        if isinstance(_reach.get("reduction_percentage"), (int, float)):
            reachability_reduction_percentage = _reach["reduction_percentage"]
        _rf_warning = _reach.get("warning")
        if isinstance(_rf_warning, str) and _rf_warning:
            reachability_warnings.append(_rf_warning)
        # #520 (the fable+astra fold): the seed-quality advisory forwards on
        # the same human + envelope channel as the reserved warning — its own
        # key at the producer, delivered here so it can never be silently
        # dropped for lack of a forwarding path.
        _rf_blackout = _reach.get("blackout_advisory")
        if isinstance(_rf_blackout, str) and _rf_blackout:
            reachability_warnings.append(_rf_blackout)
        # #328: the Python-path level fallback (codeql/exploitable accepted,
        # reachability-only run) reaches the artifact instead of dying on
        # stderr. Present-only forward — records without the key (non-Python
        # paths, plain reachable) are untouched, so the forward never
        # fabricates a fallback.
        _fb_warning = _reach.get("level_fallback_warning")
        if isinstance(_fb_warning, str) and _fb_warning:
            reachability_warnings.append(_fb_warning)
        # The level that actually ran, when the record says one (#707: on a
        # multi-language scan the aggregate claims it only when every
        # language's record AGREES — a mixed-level scan warns instead).
        _eff = _reach.get("effective_processing_level")
        if isinstance(_eff, str) and _eff:
            _reach_telemetry["effective_processing_level"] = _eff
        # #707: the per-language kept decomposition — the scan-wide figures
        # above are the sums; this additive map names each language's own
        # kept count (an unfiltered language's whole unit count) so the
        # artifact's reachability figures ARE per-language, the falsifier's
        # first disjunct.
        _pl = _reach.get("per_language")
        if isinstance(_pl, dict):
            _reach_telemetry["reachability_per_language"] = _pl
        # #301: the prune classification (orphan = missing-edge ROOT
        # candidate; dead_cluster = downstream shadow) previously reached no
        # consumer — forward it present-only so pipeline_output carries the
        # signal that distinguishes genuinely-dead code from missing edges.
        for _tk in ("pruned_orphan_count", "pruned_in_dead_cluster_count",
                    "pruned_forward_called_by_reachable_count",
                    # #602: the promoted-vs-retained decomposition — the
                    # counterfactual structural baseline and the units the
                    # LLM extras added beyond it (present-only: a language
                    # that could not measure the baseline contributes
                    # nothing, never a fabricated 0).
                    "structural_reachable_units", "units_newly_reachable",
                    "reachability_baseline_languages"):
            _tv = _reach.get(_tk)
            if isinstance(_tv, int):
                _reach_telemetry[_tk] = _tv
        _bf = _reach.get("pruned_by_file")
        if isinstance(_bf, dict):
            _reach_telemetry["pruned_by_file"] = _bf
        # #602: the synthetic-only baseline marker (a str) — forwarded
        # like the advisory below, not summed.
        _bl = _reach.get("reachability_baseline")
        if isinstance(_bl, str) and _bl:
            _reach_telemetry["reachability_baseline"] = _bl
        _oa = _reach.get("orphan_advisory")
        if isinstance(_oa, str) and _oa:
            _reach_telemetry["orphan_advisory"] = _oa
        # #722: the orphan guard's decision (its counters) rides the
        # telemetry present-only, so the deliverable explains a kept set
        # the seeds alone do not reach.
        _og = _reach.get("orphan_guard")
        if isinstance(_og, dict):
            _reach_telemetry["orphan_guard"] = _og
    elif total_units > 0 and (processing_level or "").lower() not in ("", "all", "none"):
        reachability_warnings.append(
            f"Reachability filtering was requested (level={processing_level!r}) "
            "but no reachability_filter record was found; reachable_units falls "
            "back to total_units and may overstate reachability."
        )

    # reachable_units is a parse-stage count (units the filter kept); total_units
    # is the analyze-stage total (which --limit / subset runs can truncate below
    # the kept set). Guard the cross-stage case so the report never silently
    # shows reachable_units > total_units without explanation.
    if isinstance(reachable_units, int) and reachable_units > total_units:
        reachability_warnings.append(
            f"reachable_units ({reachable_units}) exceeds analyzed total_units "
            f"({total_units}): analysis covered a subset of the reachable units "
            "(e.g. --limit). reachable_units is the reachability filter's kept "
            "count; units_analyzed reflects what was actually analyzed."
        )

    pipeline_output = {
        "repository": {
            "name": repo_name or experiment.get("dataset", "unknown"),
            "url": repo_url or "",
            "language": language or "",
            "commit_sha": commit_sha,
        },
        "analysis_date": datetime.now(timezone.utc).isoformat(),
        "application_type": application_type,
        # #307: the CHANGELOG-claimed coverage fields, present-only.
        **({"per_language": per_language} if per_language is not None else {}),
        **({"parse_errors": parse_errors} if parse_errors is not None else {}),
        **({"excluded_languages": excluded_languages}
           if excluded_languages is not None else {}),
        **({"degraded": degraded} if degraded is not None else {}),
        **({"coverage": coverage} if coverage is not None else {}),
        **({"discovery": discovery} if discovery is not None else {}),
        # Which path supplied the security model (Plan DoD #9). Additive key;
        # Go consumers use comma-ok access so it is safe to add.
        "context_source": context_source,
        # #621: the attacker-model descriptor, present-only (stamped at verify
        # time; absent when verification never ran or an old caller wrote
        # the artifact). The summary renders the honest absence, never a guess.
        **({"attacker_model": attacker_model} if attacker_model else {}),
        **(
            {"threat_model_sha256": threat_model_sha256}
            if threat_model_sha256
            else {}
        ),
        # Over-permissive-model warnings (previously stderr-only). Emitted as a
        # list so the report header can render them; empty list when none.
        "threat_model_warnings": list(threat_model_warnings or []),
        **({"manual_exclusions": manual_exclusions}
           if manual_exclusions is not None else {}),
        **({"manual_override_warnings": list(manual_override_warnings or [])}
           if manual_override_warnings else {}),
        **({"manual_override_filename": manual_override_filename}
           if manual_override_filename else {}),
        # #956: present-only like the receipts above
        **({"ignored_override_files": list(ignored_override_files or [])}
           if ignored_override_files else {}),
        "pipeline_stats": {
            "total_units": total_units,
            "reachable_units": reachable_units,
            # Additive reachability provenance (all tolerated by the untyped
            # pipeline_stats dict in report/schema.py):
            "original_units": original_units,
            "reachability_filter_applied": reachability_filter_applied,
            "reachability_reduction_percentage": reachability_reduction_percentage,
            "reachability_warnings": reachability_warnings,
            **_reach_telemetry,

            **_verify_scope,
            # #535: units_analyzed re-sourced from the analyze step report
            # (see _stage1_stats above). Fallback: with no analyze report and
            # no verify report, the analyze-only formula is exact; with
            # verify having run, the subtraction is contaminated — omit
            # (present-only) rather than emit a wrong integer. The rest of
            # _stage1_stats (parsed_units, stage1_errors) ALWAYS spreads.
            **_stage1_stats,
            **({"units_analyzed":
                    total_units - metrics.get("errors", 0)}
               if "units_analyzed" not in _stage1_stats
               and not _verify_scope else {}),
            "processing_level": processing_level,
            "costs": costs,
            "durations": durations,
            "skipped_steps": skipped_steps_detail,
        },
        "results": {
            # #289: re-derive from the DEDUPED findings list, not from
            # metrics (the pre-dedup count) — the same file must never
            # report 183 in results.vulnerable alongside 175 entries in
            # findings. The pre-dedup count and the dedup delta are
            # explicit so the difference is explainable, not contradictory.
            # #423: before_dedup counts the SAME list's PRE-dedup length
            # (captured above _dedup_caller_callee), so the delta is a true
            # dedup delta — never negative (the analyze-metrics population
            # diverges from the findings population when Stage-2 retains
            # vulnerabilities Stage-1 did not flag).
            "vulnerable": len(findings_data),
            "vulnerable_before_dedup": confirmed_before_dedup,
            "deduplicated": confirmed_before_dedup - len(findings_data),
            # #289: protected is its OWN key — the lossy safe-fold destroyed
            # a verdict the pipeline computes and the template has a row for.
            "safe": metrics.get("safe", 0),
            "protected": metrics.get("protected", 0),
            "inconclusive": metrics.get("inconclusive", 0),
            # #744: the identity block (present-only — see the extraction above)
            **({"inconclusive_findings": _inconclusive_findings}
               if _inconclusive_findings else {}),
            # #423 (wave r1, three axes — the F13 partition): the metrics
            # recount and the disclosure list are TWO populations that
            # deliberately overlap (verifier.py's #284 note keeps
            # errored/incomplete rows whose Stage-1 finding is vulnerable in
            # confirmed_findings; the recount buckets those same rows into
            # errors/needs_review first). With `vulnerable` counting the
            # disclosure list, the overlap rows are counted ONCE here and
            # their metrics-bucket entries are subtracted below — otherwise
            # the partition over-sums total by exactly the overlap (the
            # pre-round fix traded the negative `deduplicated` for this
            # silent +k on the live run's own shape).
            # F13: errored units are part of `total` (see units_analyzed
            # above), so the results buckets must include them or they
            # cannot reconcile to `total` — MINUS the overlap already
            # counted in `vulnerable`.
            "errors": max(0, metrics.get("errors", 0) - _k_overlap_error),
            # #284 (wave catch): incomplete verifications are ALSO part of
            # total — the partition must carry needs_review or the buckets
            # cannot reconcile (the F13 invariant, extended) — minus the
            # same overlap.
            "needs_review": max(0, metrics.get("needs_review", 0) - _k_overlap_needs),
            "total": total_units,
        },
        "findings": findings_data,
    }

    # If this scan ran in diff mode, attach the manifest + filter stats so the
    # HTML report can show a PR / incremental scan header.
    scan_dir = os.path.dirname(os.path.abspath(results_path))
    diff_meta = _load_diff_metadata(scan_dir)
    if diff_meta is not None:
        pipeline_output["diff"] = diff_meta
        _banner = (
            f"[Report] Incremental scan: base={diff_meta.get('base_ref')}, "
            f"scope={diff_meta.get('scope')}, "
            f"{diff_meta.get('units_in_diff', '?')}/{diff_meta.get('units_total_parsed', '?')} units"
        )
        if diff_meta.get("pr_number"):
            _banner += f", PR #{diff_meta['pr_number']}"
        print(_banner, file=sys.stderr)

    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    write_json(output_path, pipeline_output, ensure_ascii=False)
    print(f"  pipeline_output.json: {len(findings_data)} findings", file=sys.stderr)
    print(f"  Written to {output_path}", file=sys.stderr)

    return output_path, len(findings_data)


def generate_html_report(
    results_path: str,
    dataset_path: str,
    output_path: str,
) -> ReportResult:
    """Generate an interactive HTML report with Chart.js.

    Wraps generate_report.py via subprocess.

    Args:
        results_path: Path to experiment/results JSON.
        dataset_path: Path to dataset JSON.
        output_path: Path for the output HTML file.

    Returns:
        ReportResult with the output path.
    """
    print("[Report] Generating HTML report...", file=sys.stderr)

    # Pass step reports dir so the HTML report can include cost/time breakdown
    step_reports_dir = os.path.dirname(os.path.abspath(results_path))

    cmd = [
        # -P: no CWD on sys.path. `-m` prepends the process CWD to sys.path[0],
        # and the engine inherits the user's shell CWD — which, in the standard
        # `git clone X && cd X && openant report` flow, is INSIDE the scanned
        # untrusted repo. Without -P, a hostile ``report/`` package in that repo
        # shadows this one and its __init__ executes. This dropped when cwd=
        # _CORE_ROOT was removed to fix the wheel; -P restores the containment
        # the cwd pin held by accident.
        sys.executable, "-P", "-m", "report.html_report", results_path, dataset_path, output_path,
        "--step-reports-dir", step_reports_dir,
    ]

    # No cwd=_CORE_ROOT: these are now `-m` package invocations resolved through
    # the installed distribution, not source-tree-relative scripts. Depending on
    # cwd is what made them unrunnable from an installed wheel.
    # #303: the child resolves THIS checkout by construction (PYTHONPATH
    # precedes site-packages, so the re-pointable shared-venv .pth cannot
    # win). -P keeps the untrusted CWD off sys.path; the env keeps the
    # venv's .pth off the resolution.
    # #325 (wave r1 correction): the last two unbounded subprocess.run sites
    # IN CORE/ (the issue's item 3; parsers/<lang>/test_pipeline.py and the
    # file_io.run_utf8 pass-throughs remain unbounded on their DIRECT CLI
    # invocations, capped only through _parse_via_subprocess's 1800s):
    # the timeout convention PR #135 established for parse steps was never
    # extended to the other call sites). 30 min matches the parse bound; the
    # named diagnosis on expiry, not a bare TimeoutExpired traceback.
    result = subprocess.run(cmd, stdout=sys.stderr, stderr=sys.stderr,
                            env=child_interpreter_env(), timeout=1800)

    if result.returncode != 0:
        raise RuntimeError(f"HTML report generation failed (exit code {result.returncode})")

    print(f"  HTML report: {output_path}", file=sys.stderr)
    return ReportResult(output_path=output_path, format="html")


def generate_csv_report(
    results_path: str,
    dataset_path: str,
    output_path: str,
) -> ReportResult:
    """Export results to CSV.

    Wraps export_csv.py via subprocess.

    Args:
        results_path: Path to experiment/results JSON.
        dataset_path: Path to dataset JSON.
        output_path: Path for the output CSV file.

    Returns:
        ReportResult with the output path.
    """
    print("[Report] Generating CSV report...", file=sys.stderr)

    # -P: keep the untrusted CWD off sys.path so a hostile report/ package in the
    # scanned repo cannot shadow this one. See the html path above for the full note.
    cmd = [sys.executable, "-P", "-m", "report.csv_export", results_path, dataset_path, output_path]

    # No cwd=_CORE_ROOT: these are now `-m` package invocations resolved through
    # the installed distribution, not source-tree-relative scripts. Depending on
    # cwd is what made them unrunnable from an installed wheel.
    # #303: same as the HTML path above — explicit resolution for the child.
    # #325: the CSV twin of the HTML bound above.
    result = subprocess.run(cmd, stdout=sys.stderr, stderr=sys.stderr,
                            env=child_interpreter_env(), timeout=1800)

    if result.returncode != 0:
        raise RuntimeError(f"CSV export failed (exit code {result.returncode})")

    print(f"  CSV report: {output_path}", file=sys.stderr)
    return ReportResult(output_path=output_path, format="csv")


def generate_summary_report(
    results_path: str,
    output_path: str,
    llm_config_name: str | None = None,
    registry=None,
) -> ReportResult:
    """Generate LLM-based summary report (Markdown).

    Calls report/generator.py directly (in-process) for proper cost tracking.

    Args:
        results_path: Path to pipeline_output.json or results JSON.
        output_path: Path for the output Markdown file.
        llm_config_name: Name of the llm-config to use. ``None`` falls
            through to the file's ``default_llm`` (or the built-in
            ``openant-default``).

    Returns:
        ReportResult with the output path and usage info.
    """
    from report.generator import generate_summary_report as _generate_summary, merge_dynamic_results
    from report.schema import validate_pipeline_output, ValidationError
    from utilities.llm import (
        build_phase_registry,
        load_config_file,
        probe_registry_or_raise,
        resolve_llm_config,
    )

    print("[Report] Generating summary report (LLM)...", file=sys.stderr)

    pipeline_data = read_json(results_path)
    # fa18 TRUST BOUNDARY: `findings` is a model array-of-dict read back from
    # pipeline_output.json; merge_dynamic_results (below) and the summary
    # compaction iterate it with `finding.get(...)`. Normalize to dicts-only
    # once at this load, BEFORE the merge, so a non-dict element can't crash.
    # Guard on presence so an absent `findings` still trips validation's
    # "missing required field" check rather than silently validating as empty.
    if "findings" in pipeline_data:
        normalize_results(pipeline_data, "findings")
    # Merge dynamic test results if available
    pipeline_data = merge_dynamic_results(pipeline_data, results_path)

    try:
        validate_pipeline_output(pipeline_data)
    except ValidationError as e:
        raise RuntimeError(f"Invalid pipeline output: {e}")

    # Resolve the report-phase binding once and pass it through.
    # #684: when the scanner invokes this mid-scan, it passes its own
    # STARTUP-VALIDATED registry — the report uses the config the scan
    # validated (no disk re-read, no second paid probe). The standalone
    # path (no registry param) still probes.
    if registry is None:
        cf = load_config_file()
        registry = build_phase_registry(cf, resolve_llm_config(cf, llm_config_name))
        probe_registry_or_raise(registry)
    report_binding = registry.get("report")
    report_text, usage = _generate_summary(pipeline_data, report_binding)

    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    with open_utf8(output_path, "w") as f:
        f.write(report_text)

    print(f"  Summary report: {output_path}", file=sys.stderr)
    from core.tracking import cost_marker
    print(f"  Cost: ${usage['cost_usd']:.4f} ({usage['total_tokens']:,} tokens)"
          f"{cost_marker(usage)}", file=sys.stderr)

    # Record in global tracker so step_context picks it up
    _record_usage_in_tracker(usage, report_binding)

    return ReportResult(output_path=output_path, format="summary", usage=_usage_to_info(usage))


def safe_disclosure_filename(short_name: str) -> str:
    """Reduce a model-supplied name to a single safe path component.

    ``short_name`` is LLM output (``vuln.get("short_name")``), and it used to reach
    ``os.path.join`` through only ``.replace(" ", "_").upper()``. That is not
    sanitisation: ``/`` and ``..`` pass through untouched, so a name like
    ``../../../etc/pwned`` escaped the output directory and turned report generation
    into an arbitrary-write primitive.

    This matters more than a typical output-escaping bug because the threat model
    file is repository-authored and unfenced — the accepted prompt-injection gap is
    precisely a channel for steering model output, so treating that output as
    trusted compounds one accepted risk into an unaccepted one.

    Allowlist rather than blocklist: enumerate what may appear, so novel separators,
    unicode lookalikes and encoding tricks are excluded by construction instead of
    by remembering to ban them.
    """
    # #949: the field passes the pipeline schema on presence only and may be a
    # non-str (JSON) - coerce it here the way the standalone generate_all loop
    # does, instead of raising AttributeError on the way to the filename
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "_", str(short_name or "").strip())
    cleaned = cleaned.strip("._-")[:64]
    return cleaned.upper() or "UNNAMED"


def generate_disclosure_docs(
    results_path: str,
    output_dir: str,
    llm_config_name: str | None = None,
    registry=None,
) -> ReportResult:
    """Generate per-vulnerability disclosure documents.

    Calls report/generator.py directly (in-process) for proper cost tracking.

    Args:
        results_path: Path to pipeline_output.json or results JSON.
        output_dir: Directory for disclosure Markdown files.
        llm_config_name: Name of the llm-config to use. ``None`` falls
            through to the file's ``default_llm``.

    Returns:
        ReportResult with the output directory path and usage info.
    """
    from concurrent.futures import ThreadPoolExecutor, as_completed
    from report.generator import generate_disclosure as _generate_disclosure, _extract_usage, _merge_usage, merge_dynamic_results
    from report.schema import validate_pipeline_output, ValidationError
    from utilities.llm import (
        build_phase_registry,
        load_config_file,
        lookup_pricing,
        probe_registry_or_raise,
        resolve_llm_config,
    )
    from utilities.llm.adapter import LLMResponseError

    print("[Report] Generating disclosure documents (LLM)...", file=sys.stderr)

    pipeline_data = read_json(results_path)
    # fa18 TRUST BOUNDARY: normalize model `findings` to dicts-only at load,
    # BEFORE merge_dynamic_results / the disclosure-eligibility enumerate below,
    # so a non-dict element can't crash `finding.get("stage2_verdict")`.
    # Presence-guarded (see generate_summary_report for rationale).
    if "findings" in pipeline_data:
        normalize_results(pipeline_data, "findings")
    # Merge dynamic test results if available
    pipeline_data = merge_dynamic_results(pipeline_data, results_path)

    try:
        validate_pipeline_output(pipeline_data)
    except ValidationError as e:
        raise RuntimeError(f"Invalid pipeline output: {e}")

    os.makedirs(output_dir, exist_ok=True)

    # Resolve the report-phase binding once and reuse across the
    # ThreadPoolExecutor — adapters are stateless dispatchers, safe
    # to share. #684: the scanner's validated registry threads through;
    # the standalone path probes.
    if registry is None:
        cf = load_config_file()
        registry = build_phase_registry(cf, resolve_llm_config(cf, llm_config_name))
        probe_registry_or_raise(registry)
    report_binding = registry.get("report")

    product_name = pipeline_data["repository"]["name"]
    all_usages = []
    count = 0

    # Collect findings eligible for a disclosure document.
    #
    # Eligibility is defined once in core.verdict_taxonomy.DISCLOSURE_ELIGIBLE
    # (shared with report/generator.py and report/__main__.py) so the producer
    # (this module's stage2_verdict mapping) and every disclosure filter stay in
    # lock-step -- a verdict the producer can emit but no filter accepts is a
    # silently-dropped finding. "unverified" (Stage-2 could not COMPLETE) stays
    # eligible; "rejected" (Stage 2 actively downgraded) stays excluded.
    confirmed = [
        (i, finding) for i, finding in enumerate(pipeline_data["findings"], 1)
        if finding.get("stage2_verdict") in DISCLOSURE_ELIGIBLE
    ]

    if not confirmed:
        print("  No confirmed vulnerabilities to generate disclosures for.", file=sys.stderr)
    else:
        print(f"  Generating {len(confirmed)} disclosures in parallel (8 workers)...",
              file=sys.stderr)

        def _one(args):
            i, finding = args
            disclosure_text, usage = _generate_disclosure(finding, product_name, report_binding)
            # #949: the filename and path are built INSIDE the try - any failure
            # after the adapter returned (the filename construction included)
            # carries the billed call's usage on the exception
            try:
                filename = f"DISCLOSURE_{i:02d}_{safe_disclosure_filename(finding['short_name'])}.md"
                filepath = os.path.join(output_dir, filename)
                with open_utf8(filepath, "w") as f:
                    f.write(disclosure_text)
            except BaseException as exc:
                # #728 (r2-F1): a failure AFTER the adapter returned (the
                # file write) leaves a billed call behind — its usage rides
                # the exception so the loop can count it
                exc.disclosure_usage = usage
                raise
            return finding["short_name"], filepath, usage

        executor = ThreadPoolExecutor(max_workers=8)
        futures = {}
        _failure = None
        _interrupted = False
        _consumed = set()
        # #728: one failing disclosure must neither abandon the completed
        # disclosures' usage nor leak the executor. Before this the loop
        # appended each future's usage only as it yielded and re-raised a
        # failed result at once — the remaining futures' usage was never
        # read, the merged-usage recording after the loop was never
        # reached (the per-call adapter path records nothing itself), and
        # an ordinary exception skipped the shutdown (only the interrupt
        # handler cleaned up), so paid workers kept calling while the
        # scanner finalized. Submission is inside the protected region
        # too (the final audit's C728-01): a submit that raises (a thread
        # that cannot start) drains and accounts the work already accepted.
        try:
            for item in confirmed:
                futures[executor.submit(_one, item)] = item
            for future in as_completed(futures):
                _consumed.add(future)
                try:
                    name, filepath, usage = future.result()
                except KeyboardInterrupt:
                    # a KeyboardInterrupt delivered HERE is the main
                    # thread's (signals reach the main thread only; no
                    # production code raises one from a worker) — it
                    # propagates at once; every other base exception a
                    # worker raises (r2-F3: a SystemExit) drains the running
                    # siblings like an ordinary error, then propagates after
                    # the loop
                    raise
                except BaseException as exc:
                    # (r2-F5: never skipped by exception TYPE — a worker that
                    # raises CancelledError itself is a real failure. A future
                    # THIS loop cancelled never ran and surfaces here as
                    # CancelledError with a failure already remembered, so it
                    # is drained like the rest; the ledger's surviving
                    # state-gate mutant showed a gate in front was redundant.)
                    if _failure is None:
                        _failure = exc
                        # stop paying for disclosures this run will not use:
                        # every future not yet running is cancelled (the
                        # running ones finish and their usage is read below)
                        for pending in futures:
                            pending.cancel()
                    # #728 (r1-F1): a billed failure the adapter raised
                    # carries its usage (#537) — and this aggregate is its
                    # only accounting path here (the adapter is called
                    # directly, with no per-call record), so a refused or
                    # rejected disclosure's spend joins the merge
                    if isinstance(exc, LLMResponseError) and (
                            exc.input_tokens or exc.output_tokens or exc.usage_details):
                        all_usages.append(_extract_usage(
                            exc.input_tokens, exc.output_tokens, report_binding.model,
                            usage_details=exc.usage_details,
                            pricing=lookup_pricing(report_binding)))
                    # r2-F1: a failure after the adapter returned (the file
                    # write) carries the billed call's usage on the exception
                    _written = getattr(exc, "disclosure_usage", None)
                    if isinstance(_written, dict):
                        all_usages.append(_written)
                    continue
                all_usages.append(usage)
                count += 1
                # r3-F2: the per-success progress line is the #701 class
                # too — a stderr that fails here must not mask a remembered
                # worker failure nor stop the drain
                try:
                    print(f"  [{count}/{len(confirmed)}] {name} -> {filepath}",
                          file=sys.stderr)
                except Exception:
                    pass
        except BaseException as exc:
            # the main thread's interrupt (or any other base exception
            # here): remember it FIRST (r2-F2) so the completed
            # disclosures' usage is recorded in the finally even when the
            # message cannot be printed (a closed stderr — the #701 class).
            # The bare raise below re-raises THIS exception whatever
            # `_failure` holds; the guard on the success print is what keeps
            # a stderr failure from masking a worker's remembered failure,
            # and this conditional only keeps `_failure` pointing at the
            # first failure seen (r4-F1: no precedence rule beyond that).
            if _failure is None:
                _failure = exc
            if isinstance(exc, KeyboardInterrupt):
                # (r8-F1) the interrupt must never wait — even when the
                # failure it interrupts was a worker's, remembered earlier
                _interrupted = True
                try:
                    print("\n[Report] Interrupted — cancelling pending disclosures...",
                          file=sys.stderr, flush=True)
                except Exception:
                    pass
            raise
        finally:
            # an interrupt must not wait (#417: the exit-130 contract); any
            # other failure waits for the work already accepted (a submit
            # that raised mid-way leaves earlier disclosures running — their
            # spend is accounted when they finish, never abandoned). A
            # Ctrl-C that lands DURING that wait (r9-F1) must not skip the
            # harvest and the record below: it is held and re-raised after
            # them.
            _late_interrupt = None
            try:
                executor.shutdown(wait=_failure is not None and not _interrupted,
                                   cancel_futures=True)
            except KeyboardInterrupt as _ki:
                _late_interrupt = _ki
            # (r10-F1) a held late interrupt on a SUCCESSFUL run records
            # too: the re-raise below would otherwise skip the normal-path
            # record and lose the whole run's spend
            if _failure is not None or _late_interrupt is not None:
                # (the final audit's C728-02) a disclosure that already
                # COMPLETED when the loop stopped (an interrupt lands before
                # its future was yielded) is accounted without waiting for
                # anything still running; a future the loop cancelled has no
                # result and is skipped by its own state
                for future in futures:
                    if future in _consumed or not future.done() or future.cancelled():
                        continue
                    try:
                        _r = future.result()
                    except BaseException as _exc:
                        if isinstance(_exc, LLMResponseError) and (
                                _exc.input_tokens or _exc.output_tokens or _exc.usage_details):
                            all_usages.append(_extract_usage(
                                _exc.input_tokens, _exc.output_tokens, report_binding.model,
                                usage_details=_exc.usage_details,
                                pricing=lookup_pricing(report_binding)))
                        _w = getattr(_exc, "disclosure_usage", None)
                        if isinstance(_w, dict):
                            all_usages.append(_w)
                        continue
                    all_usages.append(_r[2])
                if all_usages:
                    # the completed disclosures' spend is recorded before the
                    # failure propagates — the aggregate is its only accounting
                    # path (the adapter is called directly, with no per-call record)
                    _record_usage_in_tracker(_merge_usage(all_usages), report_binding)
            if _late_interrupt is not None:
                raise _late_interrupt
        if _failure is not None:
            raise _failure

    merged_usage = _merge_usage(all_usages) if all_usages else {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0, "cost_usd": 0.0}

    print(f"  Disclosures: {count} files in {output_dir}", file=sys.stderr)
    from core.tracking import cost_marker
    print(f"  Cost: ${merged_usage['cost_usd']:.4f} ({merged_usage['total_tokens']:,} tokens)"
          f"{cost_marker(merged_usage)}", file=sys.stderr)

    # Record in global tracker so step_context picks it up
    _record_usage_in_tracker(merged_usage, report_binding)

    return ReportResult(output_path=output_dir, format="disclosure", usage=_usage_to_info(merged_usage))


def _record_usage_in_tracker(usage: dict, binding):
    """Record usage in the global TokenTracker so step_context captures it.

    The ``binding`` is the report-phase :class:`PhaseBinding` that
    produced the tokens. Both the recorded ``model`` and the cost
    rate must come from it — hardcoding either would lie when the
    report phase is configured against anything other than opus.
    """
    try:
        from utilities.llm import lookup_pricing
        from utilities.llm_client import get_global_tracker
        tracker = get_global_tracker()
        # Record as a single aggregated call
        if usage.get("total_tokens", 0) > 0:
            tracker.record_call(
                model=binding.model,
                input_tokens=usage["input_tokens"],
                output_tokens=usage["output_tokens"],
                pricing=lookup_pricing(binding),
                # #211 pass-through capture: verbatim when the generator's
                # usage dict carries it; never in the cost math.
                usage_details=usage.get("usage_details"),
                # #624: the aggregate record covers the report phase's
                # completions (the merged count), never silently 1.
                turns=usage.get("completions", 1),
            )
    except Exception as exc:
        # #605: the drop is COUNTED and NAMED, never silent — the report
        # generation continues (the artifact is already written), but the
        # accounting failure surfaces in the step/scan artifacts (the
        # module-level counter) and on stderr with the exception class.
        # The counter import is GUARDED separately: the swallowed exception
        # may itself have been the import failure inside the try — the
        # fallback never re-raises out of this handler (the pristine `pass`
        # never raised; the fix must not either).
        try:
            from utilities.llm_client import record_accounting_error
            record_accounting_error()
        except Exception:
            # The counting mechanism is unavailable: the stderr line below
            # is the only remaining signal — still never silent. The print
            # is itself guarded (#701, the #644 precedent at
            # agent.py:431-453): a closed/encoding-broken stderr raising
            # HERE would escape the handler — the diagnostic path becoming
            # the failure is the exact class this handler exists to
            # prevent.
            try:
                print("[report] accounting hand-off failed AND the counter "
                      "is unavailable", file=sys.stderr)
            except Exception:
                pass  # stderr unavailable — no durable signal remains;
                      # the return still completes the report path
        # #701: the always-line is guarded the same way — a closed stderr
        # must never turn the completed-report hand-off into a raise.
        try:
            print(f"[report] accounting hand-off failed "
                  f"({type(exc).__name__}): {exc}", file=sys.stderr)
        except Exception:
            pass  # stderr unavailable — the #605 counter already carried
                  # the durable signal above


def _usage_to_info(usage: dict):
    """Convert a usage dict to a UsageInfo dataclass.

    #598: the incompleteness metadata flows through — the CLI report's
    usage must never claim a complete cost the pipeline did not have
    (the same #216 contract the tracker path enforces)."""
    from core.schemas import UsageInfo
    return UsageInfo(
        total_calls=1,
        # #624: the aggregate record's turn figure — the same completions
        # count the tracker record carries (never 0 < calls).
        total_turns=usage.get("completions", 1),
        total_input_tokens=usage.get("input_tokens", 0),
        total_output_tokens=usage.get("output_tokens", 0),
        total_tokens=usage.get("total_tokens", 0),
        total_cost_usd=usage.get("cost_usd", 0.0),
        cost_incomplete=bool(usage.get("cost_incomplete", False)),
        unpriced_models=list(usage.get("unpriced_models") or []),
        # #626: the cache line items reached this bridge and were dropped,
        # so ReportResult.usage always read 0/0/[] while the tracker's
        # totals (-> scan.report.json) carried the real figures — one scan
        # shipping two different answers. unpriced_cache_models stays its
        # OWN list: a PRICED model whose cache multipliers are missing is
        # not a model with no pricing record at all (whose spend is omitted
        # outright — a lower bound). PR#661 hunt F1: the cache kind's error
        # DIRECTION is opposite for the exclusive and inclusive field
        # shapes, so none is asserted here (see
        # utilities.llm_client.PricedUsage.unpriced_cache).
        total_cache_read_tokens=int(usage.get("cache_read_tokens") or 0),
        total_cache_write_tokens=int(usage.get("cache_write_tokens") or 0),
        unpriced_cache_models=list(usage.get("unpriced_cache_models") or []),
    )
