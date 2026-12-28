"""#718: the incomplete-scan census — ONE builder (the #644 shape).

Every report surface (the step report, the envelope, the Go HTML/SARIF
rows) must distinguish, with per-reason counts, three populations that
collapse into one "success" reading when the counts are absent:

1. verified findings (the verdict partition — already carried);
2. unreachable units (an analytical result — already carried as
   ``metadata.reachability_filter`` / ``pipeline_stats.reachable_units``);
3. **not analyzed, and why** — THIS module's population: the units the
   analyze phase dropped BEFORE analysis (the diff filter, the
   exploitable filter, the ``--limit`` truncation), plus the per-reason
   error breakdown (the #800 taxonomy buckets) and the #293
   no-verdict count.

"Not analyzed" must never silently read as "safe": every class is
PRESENT-ONLY (a clean fully-analyzed scan emits NO key — the #602
contract; a fabricated zero would break the byte-identity of clean runs
and read as a claim about classes that never fired).

The class vocabulary (the falsifier's own list — quota exhaustion, spend
gate, classification failure, truncation, sentinel/filter drops):

* ``diff_filter``          — units outside the PR-diff selection (an
                             incremental scan's deliberate scope);
* ``exploitable_filter``   — units whose security classification falls
                             outside the ``--exploitable`` keep set,
                             with the ``unclassified`` sub-count (the
                             sentinel/unenhanced shape — the "not
                             analyzed, and why" core; the rest of the
                             class is a classification-informed drop);
* ``limit``                — units truncated by ``--limit`` (the
                             priority sort keeps the most
                             security-relevant; the tail is dropped);
* ``errors``               — the per-reason breakdown of units that
                             ENTERED analysis and failed (the #800
                             buckets: ``quota``, ``rate_limit``,
                             ``context_overflow``, ``payload_too_large``,
                             ``payment_required``, ``api``);
* ``incomplete``           — the #293 no-verdict bucket (units the loop
                             gave up on: neither completed nor errored).
                             NOTE: the ANALYZE phase hard-wires this to 0
                             (the #293 adjudication — "inconclusive" is a
                             completed verdict there, not a third state);
                             the class is carried for the census's shared
                             vocabulary and the hand-stamped/aggregate
                             shapes, never fabricated by analyze.

The status derivation is UNCHANGED (the #285/#742 channels: error_count
and incomplete_count already degrade the step status; the census adds
the REASON COUNTS the issue demands, never a new status rule).
"""

SENTINEL_UNCLASSIFIED = "unclassified"

_CENSUS_CLASSES = ("diff_filter", "exploitable_filter", "limit",
                   "errors", "incomplete")


def build_not_analyzed_census(
    diff_filter: int = 0,
    exploitable_filter: int = 0,
    exploitable_unclassified: int = 0,
    limit: int = 0,
    error_breakdown: dict | None = None,
    incomplete: int = 0,
) -> dict:
    """Assemble the not-analyzed census, PRESENT-ONLY per class.

    A clean fully-analyzed scan returns ``{}`` — no key, never a
    fabricated zero (the #602 contract). Each counter is a non-int /
    non-positive SKIPPED, never coerced (the #697 F3 guard class; bool
    excluded — ``True`` is a flag, not a count). The ``errors`` class
    carries the #800 breakdown VERBATIM (its own present-only shape:
    an empty breakdown writes no ``errors`` key), and the
    ``exploitable_filter`` class carries the ``unclassified`` sub-count
    present-only (a filter whose every drop was classification-informed
    writes no sub-key).
    """
    def _count(v):
        if isinstance(v, bool) or not isinstance(v, int):
            return 0
        return v if v > 0 else 0

    census = {}
    if _count(diff_filter):
        census["diff_filter"] = _count(diff_filter)
    if _count(exploitable_filter):
        cls = {"count": _count(exploitable_filter)}
        if _count(exploitable_unclassified):
            cls[SENTINEL_UNCLASSIFIED] = _count(exploitable_unclassified)
        census["exploitable_filter"] = cls
    if _count(limit):
        census["limit"] = _count(limit)
    breakdown = {k: v for k, v in (error_breakdown or {}).items()
                 if isinstance(v, int) and not isinstance(v, bool) and v > 0}
    if breakdown:
        census["errors"] = dict(sorted(breakdown.items()))
    if _count(incomplete):
        census["incomplete"] = _count(incomplete)
    return census


def census_from_step_summary(summary: dict) -> dict:
    """Read the census back from a step-report summary (the projection's
    inverse): validates the shape, returns ``{}`` for absent/malformed
    (the reader never trusts a hand-edited record — a non-dict reads as
    nothing to disclose)."""
    if not isinstance(summary, dict):
        return {}
    raw = summary.get("not_analyzed")
    if not isinstance(raw, dict):
        return {}
    out = {}
    for k in _CENSUS_CLASSES:
        v = raw.get(k)
        if k == "errors":
            if isinstance(v, dict) and v:
                out[k] = {kk: vv for kk, vv in v.items()
                          if isinstance(vv, int) and not isinstance(vv, bool) and vv > 0}
                if not out[k]:
                    del out[k]
        elif k == "exploitable_filter":
            if isinstance(v, dict):
                c = v.get("count")
                if isinstance(c, int) and not isinstance(c, bool) and c > 0:
                    cls = {"count": c}
                    u = v.get(SENTINEL_UNCLASSIFIED)
                    if isinstance(u, int) and not isinstance(u, bool) and u > 0:
                        cls[SENTINEL_UNCLASSIFIED] = u
                    out[k] = cls
        else:
            if isinstance(v, int) and not isinstance(v, bool) and v > 0:
                out[k] = v
    return out


def merge_census(inherited: dict, own: dict) -> dict:
    """Merge an inherited census (the upstream enhance-side drops stamped
    into the dataset's metadata) with the analyzer's own classes.

    #718 (the r1-F2 catch): the DEFAULT scan path truncates in ENHANCE
    (``--limit`` with enhance on) and diff-filters there too — the
    analyzer then reads the already-narrowed dataset and its own drop
    counters are all zero, so the limit/diff classes were invisible on
    every surface. The enhancer stamps its drops into the enhanced
    dataset's ``metadata.not_analyzed``; the analyzer merges them with
    its own (the per-class counts SUM — the two sides never drop the
    same unit: the enhancer's output carries only survivors, so the
    analyzer's own diff/limit filters fire on an already-filtered
    population and contribute zero for those classes).

    The errors/incomplete classes are the ANALYZER's own (the enhancer's
    per-unit failures ride the enhance step's own accounting) — an
    inherited errors/incomplete block is IGNORED (never trusted from the
    dataset's metadata).

    The diff_filter class is OWN-WHEN-NONZERO, never summed (the r2-F1
    catch): the enhancer's diff filter is LOCAL-ONLY — the real
    ContextEnhancer returns the dataset with ALL units intact (it
    filters its working list so cross-unit context lookup spans the full
    set) — so on the default incremental path (enhance on, no --limit)
    the analyzer re-runs its diff filter over the IDENTICAL markers on
    the IDENTICAL population and its own count already covers every drop
    the enhancer counted. Summing double-counted (7 stamped + 7 re-seen
    = 14 on a 10-unit dataset — a census that misstates coverage, the
    exact class #718 exists to close). When the enhancer's --limit DID
    narrow the written dataset, the analyzer's own diff filter drops 0
    and the inherited count carries through — own-when-nonzero gives the
    right answer in every configuration.

    The limit class SUMS: the two sides genuinely drop disjoint units
    (the enhancer truncates its output; the analyzer's --limit on the
    narrowed set contributes only what fell outside it).
    """
    out = dict(own or {})
    _inh = inherited or {}
    # diff_filter: the analyzer's own count is authoritative whenever its
    # filter fired (the identical markers over the identical-or-narrowed
    # population); the inherited count carries only when the analyzer's
    # own filter saw nothing to drop
    _inh_df = _inh.get("diff_filter")
    if isinstance(_inh_df, int) and not isinstance(_inh_df, bool) and _inh_df > 0:
        if not out.get("diff_filter"):
            out["diff_filter"] = _inh_df
    # limit: the sides drop disjoint units — sum
    _inh_lim = _inh.get("limit")
    if isinstance(_inh_lim, int) and not isinstance(_inh_lim, bool) and _inh_lim > 0:
        out["limit"] = out.get("limit", 0) + _inh_lim
    inh_ef = (inherited or {}).get("exploitable_filter")
    if isinstance(inh_ef, dict):
        c = inh_ef.get("count")
        if isinstance(c, int) and not isinstance(c, bool) and c > 0:
            own_ef = out.get("exploitable_filter")
            own_count = 0
            own_uncls = 0
            if isinstance(own_ef, dict):
                _c = own_ef.get("count")
                if isinstance(_c, int) and not isinstance(_c, bool):
                    own_count = _c
                _u = own_ef.get(SENTINEL_UNCLASSIFIED)
                if isinstance(_u, int) and not isinstance(_u, bool):
                    own_uncls = _u
            merged = {"count": own_count + c}
            _u = inh_ef.get(SENTINEL_UNCLASSIFIED)
            if isinstance(_u, int) and not isinstance(_u, bool) and _u > 0:
                total_u = own_uncls + _u
                if total_u > 0:
                    merged[SENTINEL_UNCLASSIFIED] = total_u
            elif own_uncls > 0:
                merged[SENTINEL_UNCLASSIFIED] = own_uncls
            if merged["count"] > 0:
                out["exploitable_filter"] = merged
    return out


def format_census_human(census: dict) -> str:
    """Render a census as ONE human-readable reason list — the phrasing the
    Python human-facing surfaces already use (report/generator.py's
    "Pipeline Statistics" block): ``diff filter: 4; limit truncation: 3;
    errored (context_overflow: 1, quota: 1)``.

    #718 B1 (the PR#890 review catch): the TERMINAL scan-status summary
    (``core/scanner.py:_print_summary``) printed only "Units analyzed: N"
    — a scan that dropped units read IDENTICAL to one that analyzed
    everything on the surface the operator actually watches, which is the
    issue's own falsifier and a surface #718 names ("the scan status").
    The renderer lives HERE, beside the builder and the reader, so the
    terminal cannot drift from the artifact surfaces: the counts are the
    reader's (``census_from_step_summary``) and the wording is the human
    summary's, pinned by a test.

    Returns "" for an empty/non-dict census (present-only, the #602
    contract: a fully-analyzed scan prints no line at all).
    """
    if not isinstance(census, dict) or not census:
        return ""
    parts = []
    for k, v in census.items():
        if k == "exploitable_filter" and isinstance(v, dict):
            d = f"exploitable filter {v.get('count', 0)}"
            u = v.get(SENTINEL_UNCLASSIFIED)
            if isinstance(u, int) and not isinstance(u, bool) and u > 0:
                d += f" ({u} unclassified)"
            parts.append(d)
        elif k == "errors" and isinstance(v, dict):
            errs = ", ".join(f"{kk}: {vv}" for kk, vv in v.items())
            parts.append(f"errored ({errs})")
        elif isinstance(v, int) and not isinstance(v, bool):
            label = {"diff_filter": "diff filter",
                     "limit": "limit truncation",
                     "incomplete": "no verdict"}.get(k, k)
            parts.append(f"{label}: {v}")
    return "; ".join(parts)
